import { marked } from 'marked'

export function Post({ post }: { post: { body: string } }) {
  return <article dangerouslySetInnerHTML={{ __html: marked(post.body) as string }} />
}
