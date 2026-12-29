import type {ReactNode} from 'react';
import useBaseUrl from '@docusaurus/useBaseUrl';
import {
  HtmlClassNameProvider,
  PageMetadata,
  SkipToContentFallbackId,
} from '@docusaurus/theme-common';
import LayoutProvider from '@theme/Layout/Provider';
import SkipToContent from '@theme/SkipToContent';

import Hero from '@site/src/components/landing/Hero';
import Limits from '@site/src/components/landing/Limits';
import Maintainer from '@site/src/components/landing/Maintainer';
import PasswordHomes from '@site/src/components/landing/PasswordHomes';
import Questions from '@site/src/components/landing/Questions';
import Receipts from '@site/src/components/landing/Receipts';
import SiteFooter from '@site/src/components/landing/SiteFooter';
import SiteNav from '@site/src/components/landing/SiteNav';
import TryIt from '@site/src/components/landing/TryIt';
import WorksWith from '@site/src/components/landing/WorksWith';
import styles from '@site/src/components/landing/landing.module.css';

// The page has a nav, a footer and a palette of its own, so it takes the
// theme's providers and leaves out `@theme/Layout`. What each section is for,
// and the rules for changing them, is in "Landing shape" in
// `docs/initial-idea/13-docs-site.md`.

const face = (family: string, weight: number, source: string) =>
  `@font-face{font-family:'${family}';font-weight:${weight};font-display:swap;src:${source}}`;
const woff2 = (url: string) => `url('${url}') format('woff2')`;

/**
 * Not in a stylesheet, because every page loads the stylesheets, and not in
 * `<Head>`, which replaces the server's tags with its own once the scripts
 * run: the page would lose its fonts for a moment.
 */
function Fonts(): ReactNode {
  const chivo = useBaseUrl('/fonts/chivo-400.woff2');
  const chivoMedium = useBaseUrl('/fonts/chivo-500.woff2');
  const geistMono = useBaseUrl('/fonts/geist-mono-400.woff2');
  const css =
    face('Chivo', 400, woff2(chivo)) +
    face('Chivo', 500, woff2(chivoMedium)) +
    face('Geist Mono', 400, woff2(geistMono)) +
    // Until Chivo is here: a system font at its width, so that no line breaks
    // differently when it comes.
    face(
      'Chivo stand-in',
      400,
      "local('Arial'),local('Liberation Sans'),local('Roboto');size-adjust:107%",
    );
  return (
    <>
      <link
        rel="preload"
        href={chivo}
        as="font"
        type="font/woff2"
        crossOrigin="anonymous"
      />
      <style dangerouslySetInnerHTML={{__html: css}} />
    </>
  );
}

export default function Home(): ReactNode {
  return (
    <HtmlClassNameProvider className={styles.root}>
      <LayoutProvider>
        <PageMetadata
          title="Audited database access for AI agents"
          description="Self-hosted MCP gateway. Give AI agents audited, SSO-gated database access without ever handing out a database URL. Rust, single Docker image, YAML permissions reviewed by PR."
        />
        <Fonts />
        <SkipToContent />
        <div className={styles.page}>
          <SiteNav />
          <main id={SkipToContentFallbackId}>
            <Hero />
            <PasswordHomes />
            <Receipts />
            <Limits />
            <WorksWith />
            <TryIt />
            <Questions />
            <Maintainer />
          </main>
          <SiteFooter />
        </div>
      </LayoutProvider>
    </HtmlClassNameProvider>
  );
}
