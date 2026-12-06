'use client'
import OpenAI from 'openai'
const client = new OpenAI({ apiKey: process.env.NEXT_PUBLIC_OPENAI_API_KEY, dangerouslyAllowBrowser: true })
export function Assistant() { return <button onClick={() => client.models.list()}>Ask</button> }
