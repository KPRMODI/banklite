import unittest
from banklite import *
from unittest.mock import MagicMock

class TestPaymentProcessor():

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
            pass
        def test_process_raises_on_zero_amount(self):
            pass
        def test_process_raises_on_negative_amount(self):
            pass
        def test_process_raises_when_amount_exceeds_limit(self):
            pass
        def test_process_accepts_amount_at_max_limit(self):
            pass
        def test_audit_records_charge_event_on_success(self):
            pass
        def test_audit_records_declined_event_on_failure(self):
            pass
        def test_audit_not_called_when_validation_fails(self):
            pass