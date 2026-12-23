import { z } from 'zod'

/** One line of text: a line break could add mail headers. */
const line = (max: number) => z.string().trim().max(max).regex(/^[^\u0000-\u001f\u007f]*$/)

/** A mail server as an admin enters it. */
export const smtpInput = z.object({
  host: line(253).min(1).regex(/^[A-Za-z0-9.:_-]+$/),
  port: z.number().int().min(1).max(65535),
  security: z.enum(['starttls', 'tls', 'none']),
  username: line(320).nullish(),
  /** Left out: keep the stored password for the same server and user. */
  password: z.string().max(1024).optional(),
  from_name: line(100),
  from_address: z.email().max(254),
})
