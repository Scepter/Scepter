// 读 SSE。`EventSource` 不能带 Authorization，所以用 fetch 的响应体自己解析。

export interface Frame {
  event: string
  data: string
  id: string | null
}

/** 按 WHATWG 的规则把一段段文本切成帧。注释（保活）不产生帧。 */
export class FrameParser {
  private rest = ''
  private event = ''
  private data: string[] = []
  private id: string | null = null

  push(text: string): Frame[] {
    const frames: Frame[] = []
    this.rest += text
    let start = 0
    for (;;) {
      const lf = this.rest.indexOf('\n', start)
      if (lf < 0) break
      const end = lf > start && this.rest[lf - 1] === '\r' ? lf - 1 : lf
      const frame = this.line(this.rest.slice(start, end))
      if (frame) frames.push(frame)
      start = lf + 1
    }
    this.rest = this.rest.slice(start)
    return frames
  }

  private line(line: string): Frame | null {
    if (line === '') {
      const { event, data, id } = this
      this.event = ''
      this.data = []
      this.id = null
      return data.length > 0 ? { event: event || 'message', data: data.join('\n'), id } : null
    }
    if (line.startsWith(':')) return null
    const colon = line.indexOf(':')
    const field = colon < 0 ? line : line.slice(0, colon)
    let value = colon < 0 ? '' : line.slice(colon + 1)
    if (value.startsWith(' ')) value = value.slice(1)
    if (field === 'event') this.event = value
    else if (field === 'data') this.data.push(value)
    else if (field === 'id') this.id = value
    return null
  }
}

/**
 * 逐帧读一个响应体。`idleMs` 里一个字节都没有也算断了：
 * 服务端 15 秒至少有一行保活，更久没有是连接已经死了，浏览器自己可能很久都发现不了。
 */
export async function readFrames(
  body: ReadableStream<Uint8Array>,
  idleMs: number,
  onFrame: (frame: Frame) => void,
): Promise<void> {
  const reader = body.getReader()
  const decoder = new TextDecoder()
  const parser = new FrameParser()
  try {
    for (;;) {
      const { done, value } = await withIdle(reader.read(), idleMs).catch((error) => {
        throw new StreamBroken('事件流断了', { cause: error })
      })
      if (done) return
      for (const frame of parser.push(decoder.decode(value, { stream: true }))) onFrame(frame)
    }
  } finally {
    // 读到一半退出（出错、超时）时把底下的连接也关掉
    reader.cancel().catch(() => {})
  }
}

/** 流断了（网络、超时）。处理帧时抛的错不包成这个：那是状态坏了，不是网络。 */
export class StreamBroken extends Error {
  override name = 'StreamBroken'
}

class StreamIdle extends Error {
  override name = 'StreamIdle'
}

function withIdle<T>(work: Promise<T>, ms: number): Promise<T> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new StreamIdle('事件流没有动静')), ms)
    work.then(resolve, reject).finally(() => clearTimeout(timer))
  })
}
