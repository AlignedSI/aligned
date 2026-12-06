import { cookies } from 'next/headers'
import jwt from 'jsonwebtoken'

export async function POST(req: Request) {
  const { email, password } = await req.json()
  if (password !== process.env.DEMO_PASSWORD) return new Response('no', { status: 401 })
  const token = jwt.sign({ email }, process.env.JWT_SECRET!)
  const jar = await cookies()
  jar.set('session_token', token, { path: '/' })
  return Response.json({ ok: true })
}
