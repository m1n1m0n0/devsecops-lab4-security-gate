def calculate_payment(amount, tax):
    if amount <= 0:
        raise ValueError("Amount must be positive")
    return amount + (amount * tax)


def process_payment(amount):
    if amount > 100000:
        return "Manual verification required"
    return "Payment processed successfully"


if __name__ == "__main__":
    print(calculate_payment(1000, 0.18))
    print(process_payment(1000))
