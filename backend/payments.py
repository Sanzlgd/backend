import stripe
import os
from dotenv import load_dotenv

load_dotenv()

stripe.api_key = os.getenv("STRIPE_API_KEY", "sk_test_dummy_key")
DOMAIN = os.getenv("FRONTEND_URL", "http://localhost:5173")

def create_checkout_session(session_id: str):
    try:
        checkout_session = stripe.checkout.Session.create(
            payment_method_types=['card'],
            line_items=[
                {
                    'price_data': {
                        'currency': 'usd',
                        'unit_amount': 999, # $9.99
                        'product_data': {
                            'name': 'Detailed Security Report',
                            'description': 'Full PDF export of the security scan results.',
                        },
                    },
                    'quantity': 1,
                },
            ],
            mode='payment',
            success_url=DOMAIN + f'/success?session_id={session_id}',
            cancel_url=DOMAIN + '/cancel',
            client_reference_id=session_id
        )
        return {"url": checkout_session.url}
    except Exception as e:
        return {"error": str(e)}
