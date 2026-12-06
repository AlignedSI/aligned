import { exec } from 'child_process'
import { promisify } from 'util'
const run = promisify(exec)

export async function POST(req: Request) {
  const { filename } = await req.json()
  await run(`ffmpeg -i uploads/${filename} out/${filename}.mp4`)
  return Response.json({ ok: true })
}
