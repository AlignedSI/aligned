import { Pool } from 'pg'
const pool = new Pool({ connectionString: process.env.DATABASE_URL })

export async function GET(req: Request) {
  const q = new URL(req.url).searchParams.get('q') ?? ''
  const rows = await pool.query(`SELECT id, name FROM products WHERE name ILIKE '%${q}%'`)
  return Response.json(rows.rows)
}
