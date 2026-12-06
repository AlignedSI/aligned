import { createClient } from '@supabase/supabase-js'
const db = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!)

export async function POST(req: Request) {
  const event = await req.json()
  if (event.type === 'checkout.session.completed') {
    await db.from('orders').update({ status: 'paid' }).eq('id', event.data.object.client_reference_id)
  }
  return Response.json({ received: true })
}
