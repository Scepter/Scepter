import { Head } from 'nextra/components'
import { getPageMap } from 'nextra/page-map'
import { Footer, Layout, Navbar } from 'nextra-theme-docs'
import 'nextra-theme-docs/style.css'
import { Logo } from '../../components/logo'
import logoStyles from '../../components/logo.module.css'

const REPO = 'https://github.com/Scepter/Scepter'

const SITE = {
  zh: {
    htmlLang: 'zh-CN',
    description: '用 Rust 编写的网络代理内核',
    footer: `© ${new Date().getFullYear()} Scepter`
  },
  en: {
    htmlLang: 'en',
    description: 'A network proxy core written in Rust',
    footer: `© ${new Date().getFullYear()} Scepter`
  }
}

export async function generateMetadata(props) {
  const { lang } = await props.params
  return {
    title: { default: 'Scepter', template: '%s – Scepter' },
    description: SITE[lang]?.description,
    icons: { icon: '/icon.svg' }
  }
}

export default async function RootLayout({ children, params }) {
  const { lang } = await params
  const site = SITE[lang] ?? SITE.en
  const logo = (
    <span style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
      <Logo size={24} className={logoStyles.brand} />
      <b>Scepter</b>
    </span>
  )
  return (
    <html lang={site.htmlLang} dir="ltr" suppressHydrationWarning>
      <Head />
      <body>
        <Layout
          navbar={<Navbar logo={logo} projectLink={REPO} />}
          pageMap={await getPageMap(`/${lang}`)}
          docsRepositoryBase={`${REPO}/tree/master/site`}
          i18n={[
            { locale: 'zh', name: '简体中文' },
            { locale: 'en', name: 'English' }
          ]}
          footer={<Footer>{site.footer}</Footer>}
        >
          {children}
        </Layout>
      </body>
    </html>
  )
}
