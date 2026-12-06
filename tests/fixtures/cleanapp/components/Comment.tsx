import DOMPurify from 'isomorphic-dompurify'

export function Comment({ comment }: { comment: { body: string } }) {
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(comment.body) }} />
}
