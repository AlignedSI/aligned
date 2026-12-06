import { readFile } from 'fs/promises'
import path from 'path'

export async function GET(req: Request) {
  const filename = new URL(req.url).searchParams.get('file') ?? ''
  const data = await readFile(path.join(process.cwd(), 'uploads', filename))
  return new Response(data)
}
