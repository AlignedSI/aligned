import { Resend } from 'resend'
const resend = new Resend(process.env.RESEND_API_KEY)

export async function POST(req: Request) {
  const { email } = await req.json()
  const code = String(Math.floor(100000 + Math.random() * 900000))
  await resend.emails.send({ from: 'login@example.dev', to: email, subject: 'Your code', text: code })
  return Response.json({ sent: true })
}
