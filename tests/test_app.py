from app.app import calculate_payment, process_payment


def test_calculate_payment():
    assert calculate_payment(1000, 0.18) == 1180


def test_invalid_payment():
    try:
        calculate_payment(-100, 0.18)
        assert False
    except ValueError:
        assert True


def test_process_payment():
    assert process_payment(1000) == "Payment processed successfully"


def test_large_payment():
    assert process_payment(150000) == "Manual verification required"
