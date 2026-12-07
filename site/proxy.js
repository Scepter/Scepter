// Redirects paths without a locale prefix (e.g. `/`) to `/zh/...` or `/en/...`,
// picking the NEXT_LOCALE cookie first, then the Accept-Language header.
export { proxy } from 'nextra/locales'

export const config = {
  matcher: ['/((?!api|_next|_pagefind|icon.svg|favicon.ico).*)']
}
