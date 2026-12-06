import { z } from 'zod'
import { createClient } from '@/lib/supabase/server'

const Patch = z.object({ display_name: z.string().max(80) }).strict()

export async function PATCH(req: Request) {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) return new Response('Unauthorized', { status: 401 })
  const parsed = Patch.safeParse(await req.json())
  if (!parsed.success) return new Response('Bad input', { status: 400 })
  await supabase.from('profiles').update({ display_name: parsed.data.display_name }).eq('id', user.id)
  return Response.json({ ok: true })
}
