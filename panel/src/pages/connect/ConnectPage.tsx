import { Checkbox } from '@base-ui/react/checkbox'
import { Field } from '@base-ui/react/field'
import { useState, type FormEvent } from 'react'
import { parseEndpoint } from '../../api/client'
import { lastEndpoint, type Login } from '../../shared/preferences'
import { Button, IconButton } from '../../ui/Button'
import { Icon } from '../../ui/Icon'
import { Logo } from '../../ui/Logo'
import css from './ConnectPage.module.css'

interface Props {
  login: Login | null
  error: string | null
  onSubmit: (login: Login) => Promise<void>
}

/** 没填过时猜一个：面板多半和内核在同一台机器上。 */
function guess(): string {
  return `http://${location.hostname || '127.0.0.1'}:9090`
}

export function ConnectPage({ login, error, onSubmit }: Props) {
  const [endpoint, setEndpoint] = useState(login?.endpoint ?? lastEndpoint() ?? guess())
  const [token, setToken] = useState(login?.token ?? '')
  /** 自动填上的那份令牌只属于它的地址，不能发给别的。手填的不管。 */
  const [filled, setFilled] = useState(login?.token ? login : null)
  const [remember, setRemember] = useState(login?.remember ?? false)
  const [visible, setVisible] = useState(false)
  const [invalid, setInvalid] = useState(false)
  const [mismatch, setMismatch] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  async function submit(event: FormEvent) {
    event.preventDefault()
    const parsed = parseEndpoint(endpoint)
    setInvalid(parsed === null)
    if (parsed === null || busy) return
    if (filled && parsed !== filled.endpoint && token.trim() === filled.token) {
      setToken('')
      setFilled(null)
      setMismatch(filled.endpoint)
      return
    }
    setMismatch(null)
    setBusy(true)
    await onSubmit({ endpoint: parsed, token: token.trim(), remember })
    setBusy(false)
  }

  return (
    <div className={css.page}>
      <main className={css.main}>
        <form className={css.card} onSubmit={submit}>
          <Logo size={32} />
          <h1 className={css.title}>连接到 Scepter 内核</h1>

          <Field.Root className={css.field} invalid={invalid}>
            <Field.Label>地址</Field.Label>
            <Field.Control
              className={css.input}
              value={endpoint}
              onValueChange={(value) => {
                setEndpoint(value)
                setInvalid(false)
              }}
              inputMode="url"
              autoCapitalize="none"
              autoComplete="url"
              spellCheck={false}
            />
            <Field.Error className={css.error} match={invalid}>
              写成 http://192.168.1.1:9090 这样
            </Field.Error>
          </Field.Root>

          <Field.Root className={css.field}>
            <Field.Label>访问令牌</Field.Label>
            <div className={css.secret}>
              <Field.Control
                className={css.input}
                type={visible ? 'text' : 'password'}
                value={token}
                onValueChange={setToken}
                autoComplete="current-password"
                autoCapitalize="none"
                spellCheck={false}
              />
              <IconButton
                className={css.eye}
                label={visible ? '隐藏令牌' : '显示令牌'}
                aria-pressed={visible}
                onClick={() => setVisible(!visible)}
              >
                <Icon name="eye" />
              </IconButton>
            </div>
          </Field.Root>

          <label className={css.remember}>
            <Checkbox.Root className={css.checkbox} checked={remember} onCheckedChange={setRemember}>
              <Checkbox.Indicator className={css.check}>
                <Icon name="check" size={12} />
              </Checkbox.Indicator>
            </Checkbox.Root>
            <span>
              在这个浏览器里记住令牌
              <small>令牌能完全控制内核，不要在公用的电脑上勾选</small>
            </span>
          </label>

          {mismatch !== null && (
            <p className={css.alert} role="alert">
              <Icon name="alert" />
              存下的令牌是 {mismatch} 的，没有发给新的地址，请重新填
            </p>
          )}
          {error && mismatch === null && (
            <p className={css.alert} role="alert">
              <Icon name="alert" />
              {error}
            </p>
          )}
          <Button type="submit" look="primary" className={css.submit} busy={busy}>
            连接
          </Button>
        </form>
      </main>

      <aside className={css.help}>
        <h2>打开 Control API</h2>
        <p>在内核的配置文件里加上这一段，然后重启内核：</p>
        <pre className={css.code}>{example(endpoint)}</pre>
        <p>
          <code>allowed-origins</code> 是打开面板的地址，要一字不差，结尾没有 /。
        </p>
        <p>
          在回环以外的地址上监听要写 <code>allow-plaintext: true</code>
          。接口是明文的，只在可信的内网里这样用。
        </p>
      </aside>
    </div>
  )
}

function example(endpoint: string): string {
  const parsed = parseEndpoint(endpoint)
  const url = parsed ? new URL(parsed) : null
  const host = url?.hostname ?? '127.0.0.1'
  // 域名、反向代理时，监听地址要用户自己定
  const literal = /^[\d.]+$/.test(host) || host.startsWith('[')
  const listen = `${literal ? host : '127.0.0.1'}:${url?.port || '9090'}`
  const loopback = !literal || host.startsWith('127.') || host === '[::1]'
  return [
    'control-api:',
    `  listen: ${host.startsWith('[') ? `"${listen}"` : listen}`,
    '  secret: "至少 16 个字符的随机串"',
    `  allowed-origins: ["${location.origin}"]`,
    ...(loopback ? [] : ['  allow-plaintext: true']),
  ].join('\n')
}
