import unittest
from unittest.mock import MagicMock, patch, call, ANY

from banklite import (
    Transaction,         
    FraudCheckResult,    
    PaymentGateway,    
    FraudDetector,      
    EmailClient,         
    AuditLog,           
    TransactionRepository, 
    PaymentProcessor,    
    FraudAwareProcessor, 
    StatementBuilder,    
)

class TestPaymentProcessor(unittest.TestCase):

    def setUp(self):
        self.gateway = MagicMock()
        self.audit   = MagicMock()
        self.proc    = PaymentProcessor(self.gateway, self.audit)
  
    def _make_tx(self, amount=100.00, tx_id="TX-001", user_id=1):
        """Helper: build a Transaction. Keeps test setup DRY.
        Default values mean each test only specifies what it cares about."""
        return Transaction(tx_id=tx_id, user_id=user_id, amount=amount)

    def test_process_returns_success_when_gateway_charges(self):
        self.gateway.charge.return_value = True
        tx = self._make_tx()
        result = self.proc.process(tx)
        self.assertEqual(result, "success")

    def test_process_returns_declined_when_gateway_declines(self):
        self.gateway.charge.return_value = False
        tx = self._make_tx()
        result = self.proc.process(tx)
        self.assertEqual(result, "declined")
    def test_process_raises_on_zero_amount(self):
        tx = self._make_tx(amount=0.00)
        with self.assertRaises(ValueError):
            self.proc.process(tx)
        self.gateway.charge.assert_not_called()
        self.audit.record.assert_not_called()

    def test_process_raises_on_negative_amount(self):
        tx = self._make_tx(amount=-50.00)
        with self.assertRaises(ValueError):
            self.proc.process(tx)
        self.gateway.charge.assert_not_called()


    def test_process_raises_when_amount_exceeds_limit(self):
        tx = self._make_tx(amount=10_001.01)

        with self.assertRaises(ValueError):
            self.proc.process(tx)

    def test_process_accepts_amount_at_max_limit(self):
        self.gateway.charge.return_value = True
        tx = self._make_tx(amount=10_000.00)
        result = self.proc.process(tx)
        self.assertEqual(result, "success")

    def test_audit_records_charge_event_on_success(self):
        self.gateway.charge.return_value = True
        tx = self._make_tx(tx_id="TX-999", amount = 250.00)
        self.proc.process(tx)
        self.audit.record.assert_called_once_with(
            "CHARGED", "TX-999", {"amount": 250.00}
        )

    def test_audit_records_declined_event_on_failure(self):
        self.gateway.charge.return_value = False
        tx = self._make_tx(tx_id="TX-888", amount = 75.00)
        self.proc.process(tx)
        self.audit.record.assert_called_once_with(
            "DECLINED", "TX-888", {"amount": 75.00}
        )

    def test_audit_not_called_when_validation_fails(self):
        tx = self._make_tx(amount=-1.00)

        with self.assertRaises(ValueError):
            self.proc.process(tx)
        self.audit.record.assert_not_called()


class TestFraudAwareProcessor(unittest.TestCase):

    def setUp(self):
        self.gateway = MagicMock()
        self.detector   = MagicMock()
        self.mailer   = MagicMock()
        self.audit = MagicMock()
        self.proc    = FraudAwareProcessor(
            gateway=self.gateway,
            detector=self.detector,
            mailer=self.mailer,
            audit=self.audit
        )
    
    def _safe_result(self, risk_score = 0.1):
        return FraudCheckResult(approved=True, risk_score=risk_score)
    
    def _fraud_result(self, risk_score = 0.9):
        return FraudCheckResult(approved=False, risk_score=risk_score, reason="Suspicious")
    
    def _make_tx(self, tx_id="TX-F01", user_id=42, amount=500.00):
        return Transaction(tx_id=tx_id, user_id=user_id, amount=amount)
    
    def test_high_risk_returns_blocked(self):
        self.detector.check.return_value = self._fraud_result(risk_score = 0.90)
        tx = self._make_tx()

        result = self.proc.process(tx)
        self.assertEqual(result, "blocked")

    def test_high_risk_does_not_charge_the_card(self):
        self.detector.check.return_value = self._fraud_result()
        tx = self._make_tx()

        self.proc.process(tx)

        self.gateway.charge.assert_not_called()

    def test_exactly_at_threshold_is_treated_as_fraud(self):
        self.detector.check.return_value = self._fraud_result(risk_score = 0.75)
        tx = self._make_tx()

        result = self.proc.process(tx)

        self.assertEqual(result, "blocked")
        self.gateway.charge.assert_not_called()


    def test_just_below_threshold_is_not_blocked(self):
        self.detector.check.return_value = self._safe_result(risk_score = 0.749)
        self.gateway.charge.return_value = True
        tx = self._make_tx()

        result = self.proc.process(tx)

        self.assertEqual(result, "success")

    def test_fraud_alert_email_send_with_correct_args(self):
        self.detector.check.return_value = self._fraud_result()
        tx = self._make_tx(tx_id="TX-FRAUD", user_id=77)
        self.proc.process(tx)
        self.mailer.send_fraud_alert.assert_called_once_with(77, "TX-FRAUD")

    def test_fraud_audit_records_blocked_event(self):
        self.detector.check.return_value = self._fraud_result(risk_score = 0.88)
        tx = self._make_tx(tx_id="TX-BLK")
        self.proc.process(tx)

        self.audit.record.assert_called_once_with(
            "BLOCKED", "TX-BLK", {"risk": 0.88}
        )

    def test_low_risk_successful_charge_returns_success(self):
        self.detector.check.return_value = self._safe_result()  
        self.gateway.charge.return_value = True            
        tx = self._make_tx()

        result = self.proc.process(tx)

        self.assertEqual(result, "success")


    def test_receipt_email_sent_on_successful_charge(self):

        self.detector.check.return_value = self._safe_result()
        self.gateway.charge.return_value = True

        tx = self._make_tx(tx_id="TX-OK", user_id=5, amount=123.45)

        self.proc.process(tx)

        self.mailer.send_receipt.assert_called_once_with(5, "TX-OK", 123.45)

    
    def test_fraud_alert_not_sent_on_successful_charge(self):

        self.detector.check.return_value = self._safe_result()
        self.gateway.charge.return_value = True
        tx = self._make_tx()

        self.proc.process(tx)

        self.mailer.send_fraud_alert.assert_not_called()
    
    def test_low_risk_declined_charge_returns_declined(self):
  
        self.detector.check.return_value = self._safe_result()
        self.gateway.charge.return_value = False  
        tx = self._make_tx()

        result = self.proc.process(tx)

        self.assertEqual(result, "declined")
    
    def test_receipt_not_sent_on_declined_charge(self):

        self.detector.check.return_value = self._safe_result()
        self.gateway.charge.return_value = False  # charge fails
        tx = self._make_tx()

        self.proc.process(tx)

        self.mailer.send_receipt.assert_not_called()
    

    def test_fraud_detector_connection_error_propagates(self):

        self.detector.check.side_effect = ConnectionError("Fraud API is down")
        tx = self._make_tx()

        with self.assertRaises(ConnectionError):
            self.proc.process(tx)

        self.gateway.charge.assert_not_called()
        self.mailer.send_receipt.assert_not_called()

    class TestStatementBuilder(unittest.TestCase):

        def setUp(self):
            self.repo = MagicMock()
            self.builder = StatementBuilder(self.repo)

        def test_empty_transaction_list_returns_zero_totals(self):
            self.repo.find_by_user.return_value = []

            result = self.builder.build(user_id=1)

            self.assertEqual(result["count"], 0)
            self.assertEqual(result["total_charged"], 0.0)
            self.assertIsInstance(result["transactions"], list)

        def test_only_success_transactions_are_counted_in_total(self):

            txs = [
                Transaction("TX1", 10, 100.00, status="success"),
                Transaction("TX2", 10,  50.00, status="declined"), 
                Transaction("TX3", 10, 200.00, status="success"),
                Transaction("TX4", 10,  75.00, status="pending"),   
            ]
            self.repo.find_by_user.return_value = txs

            result = self.builder.build(user_id=10)

            self.assertEqual(result["total_charged"], 300.00)  
            self.assertEqual(result["count"], 4)       

        def test_all_success_transactions_summed(self):

            txs = [
                Transaction("TX1", 2, 99.99,  status="success"),
                Transaction("TX2", 2,  0.01,  status="success"),  
                Transaction("TX3", 2, 450.00, status="success"),
            ]
            self.repo.find_by_user.return_value = txs

            result = self.builder.build(user_id=2)

            self.assertEqual(result["total_charged"], 550.00) 
        
        def test_total_is_rounded_to_two_decimal_places(self):

            txs = [
                Transaction("TX1", 3, 10.555, status="success"),
                Transaction("TX2", 3,  0.005, status="success"),
            ]
            self.repo.find_by_user.return_value = txs

            result = self.builder.build(user_id=3)

            self.assertEqual(result["total_charged"], 10.56)

        
        def test_transactions_list_is_returned_unchanged(self):

            txs = [Transaction("TX1", 4, 100.00, status="success")]
            self.repo.find_by_user.return_value = txs

            result = self.builder.build(user_id=4)

            self.assertIs(result["transactions"], txs)


