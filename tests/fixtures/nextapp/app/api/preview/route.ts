export async function GET(req: Request) {
  const url = new URL(req.url).searchParams.get('url')!
  const res = await fetch(url)
  const html = await res.text()
  return new Response(html.slice(0, 2000))
}
