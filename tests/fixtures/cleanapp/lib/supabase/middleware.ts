import { NextResponse, type NextRequest } from 'next/server'
import { createServerClient } from '@supabase/ssr'

export async function updateSession(request: NextRequest) {
  let response = NextResponse.next({ request })
  const supabase = createServerClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!, {
    cookies: { getAll: () => request.cookies.getAll(), setAll: (all) => all.forEach((c) => response.cookies.set(c.name, c.value, c.options)) },
  })
  const { data: { user } } = await supabase.auth.getUser()
  if (!user && request.nextUrl.pathname.startsWith('/api/') && !request.nextUrl.pathname.startsWith('/api/stripe/webhook')) {
    return new NextResponse('Unauthorized', { status: 401 })
  }
  return response
}
