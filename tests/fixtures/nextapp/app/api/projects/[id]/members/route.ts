import { createClient } from '@/lib/supabase/server'

// Any signed-in user can add members to any project they know the id of.
export async function POST(req: Request, { params }: { params: Promise<{ id: string }> }) {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) return new Response('Unauthorized', { status: 401 })
  const { id } = await params
  const { email, role } = await req.json()
  await supabase.from('project_members').insert({ project_id: id, email, role })
  return Response.json({ ok: true })
}
