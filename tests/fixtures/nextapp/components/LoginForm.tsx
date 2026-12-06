'use client'
export function LoginForm() {
  async function submit(email: string, password: string) {
    const r = await fetch('/api/login', { method: 'POST', body: JSON.stringify({ email, password }) })
    const { token } = await r.json()
    localStorage.setItem('auth_token', token)
  }
  return <form onSubmit={(e) => { e.preventDefault(); submit('', '') }} />
}
