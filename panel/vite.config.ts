import react from '@vitejs/plugin-react'
import { defineConfig, type Plugin } from 'vite'

// 面板里有能完全控制内核的令牌：只运行自己的脚本。内核的地址由用户填，connect-src 只能限制协议。
// 开发服务器要往页面里插内联脚本，所以只在构建时加。
const CSP = [
  "default-src 'none'",
  "script-src 'self'",
  // 定位弹出层、虚拟列表要用 style 属性
  "style-src 'self' 'unsafe-inline'",
  "font-src 'self'",
  "img-src 'self' data:",
  'connect-src http: https:',
  "base-uri 'none'",
  "form-action 'none'",
].join('; ')

function csp(): Plugin {
  return {
    name: 'csp',
    apply: 'build',
    transformIndexHtml: () => [
      {
        tag: 'meta',
        attrs: { 'http-equiv': 'Content-Security-Policy', content: CSP },
        injectTo: 'head-prepend',
      },
    ],
  }
}

// https://vite.dev/config/
export default defineConfig({
  // 相对路径：构建结果放在任何路径下都能用
  base: './',
  plugins: [react(), csp()],
  build: { assetsInlineLimit: 0 },
  // 内核的 allowed-origins 要写死来源，端口不能自己换
  server: { host: '127.0.0.1', port: 5173, strictPort: true },
})
