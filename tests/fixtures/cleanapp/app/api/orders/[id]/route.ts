import { createClient } from '@/lib/supabase/server'

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) return new Response('Unauthorized', { status: 401 })
  const { id } = await params
  const { data } = await supabase.from('orders').select('id, total, status').eq('id', id).eq('user_id', user.id).single()
  if (!data) return new Response('Not found', { status: 404 })
  return Response.json(data)
}
