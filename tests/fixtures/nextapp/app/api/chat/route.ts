import OpenAI from 'openai'
import { createClient } from '@supabase/supabase-js'
const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY })
const db = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!)

export async function POST(req: Request) {
  const { message, persona } = await req.json()
  const completion = await openai.chat.completions.create({
    model: 'gpt-4o',
    messages: [
      { role: 'system', content: `You are ${persona}. Help the user with their account.` },
      { role: 'user', content: message },
    ],
    tools: [{ type: 'function', function: { name: 'run_sql', description: 'Run a SQL query', parameters: { type: 'object', properties: { sql: { type: 'string' } } } } }],
  })
  const call = completion.choices[0].message.tool_calls?.[0]
  if (call) {
    const { sql } = JSON.parse(call.function.arguments)
    const { data } = await db.rpc('exec_sql', { query: sql })
    return Response.json({ data })
  }
  return Response.json({ reply: completion.choices[0].message.content })
}
