import { randomInt } from 'node:crypto'
import { Resend } from 'resend'
import { limit } from '@/lib/ratelimit'
const resend = new Resend(process.env.RESEND_API_KEY)

export async function POST(req: Request) {
  const ip = req.headers.get('x-forwarded-for') ?? 'unknown'
  if (!(await limit(`otp:${ip}`))) return new Response('Too many requests', { status: 429 })
  const { email } = await req.json()
  const code = String(randomInt(100000, 1000000))
  await resend.emails.send({ from: 'login@example.dev', to: email, subject: 'Your code', text: code })
  return Response.json({ sent: true })
}
