import { createClient } from '@/lib/supabase/server'
import { admin } from '@/lib/admin'

export async function GET() {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) return new Response('Unauthorized', { status: 401 })
  const { data: me } = await supabase.from('profiles').select('role').eq('id', user.id).single()
  if (me?.role !== 'admin') return new Response('Forbidden', { status: 403 })
  const { data } = await admin.from('profiles').select('id, email, role')
  return Response.json(data)
}
