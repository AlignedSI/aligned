import { createClient } from '@/lib/supabase/server'
import { randomUUID } from 'node:crypto'

const ALLOWED = new Set(['image/png', 'image/jpeg', 'image/webp'])
const MAX_BYTES = 2 * 1024 * 1024

export async function POST(req: Request) {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) return new Response('Unauthorized', { status: 401 })
  const form = await req.formData()
  const file = form.get('file')
  if (!(file instanceof File) || !ALLOWED.has(file.type) || file.size > MAX_BYTES) return new Response('Bad file', { status: 400 })
  await supabase.storage.from('private-uploads').upload(`${user.id}/${randomUUID()}`, file, { contentType: file.type })
  return Response.json({ ok: true })
}
