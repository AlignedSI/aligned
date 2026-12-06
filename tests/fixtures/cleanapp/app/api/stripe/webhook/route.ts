import Stripe from 'stripe'
import { admin } from '@/lib/admin'
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!)

export async function POST(req: Request) {
  const raw = await req.text()
  const sig = req.headers.get('stripe-signature') ?? ''
  let event: Stripe.Event
  try { event = stripe.webhooks.constructEvent(raw, sig, process.env.STRIPE_WEBHOOK_SECRET!) } catch { return new Response('bad signature', { status: 400 }) }
  if (event.type === 'checkout.session.completed') {
    await admin.from('orders').update({ status: 'paid' }).eq('id', (event.data.object as Stripe.Checkout.Session).client_reference_id)
  }
  return Response.json({ received: true })
}
