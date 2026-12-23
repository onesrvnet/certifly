import { createServer, type Socket } from 'node:net'
import type { AddressInfo } from 'node:net'

/** A small mail server without encryption: takes AUTH PLAIN for one user and keeps what it receives. */
export async function startSmtpServer(user: { name: string; password: string }) {
  const mails: string[] = []
  const sign_ins: string[] = []
  const sockets = new Set<Socket>()
  const server = createServer((socket) => {
    sockets.add(socket)
    socket.on('close', () => sockets.delete(socket))
    socket.on('error', () => {})
    let buffer = ''
    let data: string[] | null = null
    const say = (line: string) => socket.write(`${line}\r\n`)
    say('220 test')
    socket.on('data', (chunk) => {
      buffer += chunk.toString('utf8')
      for (let end = buffer.indexOf('\r\n'); end >= 0; end = buffer.indexOf('\r\n')) {
        const line = buffer.slice(0, end)
        buffer = buffer.slice(end + 2)
        if (data) {
          if (line !== '.') {
            data.push(line)
            continue
          }
          mails.push(data.join('\n'))
          data = null
          say('250 kept')
        } else if (/^EHLO/i.test(line)) {
          socket.write('250-test\r\n250 AUTH PLAIN\r\n')
        } else if (/^AUTH PLAIN /i.test(line)) {
          const [, name, password] = Buffer.from(line.slice(11), 'base64').toString('utf8').split('\0')
          sign_ins.push(password ?? '')
          say(name === user.name && password === user.password ? '235 welcome' : '535 5.7.8 Authentication credentials invalid')
        } else if (/^DATA/i.test(line)) {
          data = []
          say('354 go on')
        } else if (/^QUIT/i.test(line)) {
          say('221 bye')
          socket.end()
        } else {
          say('250 ok')
        }
      }
    })
  })
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
  return {
    port: (server.address() as AddressInfo).port,
    mails,
    /** Every password someone tried. */
    sign_ins,
    async close() {
      for (const socket of sockets) socket.destroy()
      await new Promise((resolve) => server.close(resolve))
    },
  }
}
