import { createClient } from '@/lib/supabase/server'

export async function POST(req: Request) {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) return new Response('Unauthorized', { status: 401 })
  const form = await req.formData()
  const file = form.get('file') as File
  await supabase.storage.from('public-uploads').upload(file.name, file)
  return Response.json({ ok: true })
}
