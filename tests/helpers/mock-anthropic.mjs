// A tiny stand-in for the Anthropic Messages API, for tests only. It lets us run the real Claude Code CLI
// with a dummy key and see exactly what it sends for "/aligned ..." and whether the tool calls the skill
// asks for are permitted. It plays a scripted "model": each turn is { text } or { tool: { name, input } }.
// It cannot judge audit quality; that needs a real model.
import http from 'node:http'

export function startMock(turns) {
  const requests = []
  let i = 0
  const server = http.createServer((req, res) => {
    let body = ''
    req.on('data', (c) => (body += c))
    req.on('end', () => {
      let j = {}
      try { j = JSON.parse(body) } catch { /* not json */ }
      requests.push({ method: req.method, url: req.url, body: j })
      if (req.method === 'POST' && req.url.startsWith('/v1/messages') && req.url.includes('count_tokens')) { res.writeHead(200, { 'content-type': 'application/json' }); return res.end('{"input_tokens":10}') }
      if (req.method === 'POST' && req.url.startsWith('/v1/messages')) {
        const main = Array.isArray(j.tools) && j.tools.some((t) => t.name === 'Bash')
        const turn = main ? turns[Math.min(i++, turns.length - 1)] : { text: 'ok' }
        res.writeHead(200, { 'content-type': 'text/event-stream' })
        const ev = (t, d) => res.write(`event: ${t}\ndata: ${JSON.stringify(d)}\n\n`)
        ev('message_start', { type: 'message_start', message: { id: 'msg_mock', type: 'message', role: 'assistant', model: j.model || 'mock', content: [], stop_reason: null, usage: { input_tokens: 1, output_tokens: 1 } } })
        if (turn.tool) {
          ev('content_block_start', { type: 'content_block_start', index: 0, content_block: { type: 'tool_use', id: 'toolu_mock' + i, name: turn.tool.name, input: {} } })
          ev('content_block_delta', { type: 'content_block_delta', index: 0, delta: { type: 'input_json_delta', partial_json: JSON.stringify(turn.tool.input) } })
        } else {
          ev('content_block_start', { type: 'content_block_start', index: 0, content_block: { type: 'text', text: '' } })
          ev('content_block_delta', { type: 'content_block_delta', index: 0, delta: { type: 'text_delta', text: turn.text || 'ok' } })
        }
        ev('content_block_stop', { type: 'content_block_stop', index: 0 })
        ev('message_delta', { type: 'message_delta', delta: { stop_reason: turn.tool ? 'tool_use' : 'end_turn', stop_sequence: null }, usage: { output_tokens: 3 } })
        ev('message_stop', { type: 'message_stop' })
        return res.end()
      }
      res.writeHead(200, { 'content-type': 'application/json' }); res.end('{}')
    })
  })
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({ port: server.address().port, requests, close: () => new Promise((r) => server.close(r)) })))
}

/** Text of every user-role content part across all requests, in order. */
export function userTexts(requests) {
  const out = []
  for (const r of requests) for (const m of r.body.messages || []) if (m.role === 'user') {
    const parts = Array.isArray(m.content) ? m.content : [{ type: 'text', text: m.content }]
    for (const p of parts) out.push(p.type === 'tool_result' ? JSON.stringify(p) : p.text || '')
  }
  return out
}
