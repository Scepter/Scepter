import nextra from 'nextra'

const withNextra = nextra({})

export default withNextra({
  // Nextra reads this to build per-locale page maps and then strips it,
  // so the App Router never sees Next.js' own i18n option.
  i18n: {
    locales: ['en', 'zh'],
    defaultLocale: 'en'
  },
  turbopack: {
    resolveAlias: {
      'next-mdx-import-source-file': './mdx-components.js'
    }
  }
})
