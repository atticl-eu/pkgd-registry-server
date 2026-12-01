import {themes as prismThemes} from 'prism-react-renderer';
import type {Config} from '@docusaurus/types';
import type * as Preset from '@docusaurus/preset-classic';

const config: Config = {
  title: 'pkgd Documentation',
  tagline: 'A fast, signed Linux package manager written in Rust',
  favicon: 'img/logo.svg',

  future: {
    v4: true,
  },

  url: 'https://pkgd.cc',
  baseUrl: '/docs/',

  organizationName: 'pkgd',
  projectName: 'pkgd',

  onBrokenLinks: 'throw',

  i18n: {
    defaultLocale: 'en',
    locales: ['en'],
  },

  presets: [
    [
      'classic',
      {
        docs: {
          routeBasePath: '/',
          sidebarPath: './sidebars.ts',
        },
        blog: false,
        theme: {
          customCss: './src/css/custom.css',
        },
      } satisfies Preset.Options,
    ],
  ],

  themeConfig: {
    colorMode: {
      defaultMode: 'dark',
      respectPrefersColorScheme: true,
    },
    navbar: {
      title: 'pkgd Docs',
      logo: {
        alt: 'pkgd Logo',
        src: 'img/logo.svg',
      },
      items: [
        {
          type: 'docSidebar',
          sidebarId: 'docsSidebar',
          position: 'left',
          label: 'Documentation',
        },
        {
          to: '/cli/overview',
          label: 'CLI Reference',
          position: 'left',
        },
        {
          href: 'https://pkgd.cc',
          label: 'Registry',
          position: 'right',
        },
        {
          href: 'https://github.com/cv-rf/pkgd',
          label: 'GitHub',
          position: 'right',
        },
      ],
    },
    footer: {
      style: 'dark',
      links: [
        {
          title: 'Documentation',
          items: [
            {
              label: 'Introduction',
              to: '/',
            },
            {
              label: 'Installation',
              to: '/getting-started/installation',
            },
            {
              label: 'Quickstart',
              to: '/getting-started/quickstart',
            },
          ],
        },
        {
          title: 'CLI Reference',
          items: [
            {
              label: 'CLI Overview',
              to: '/cli/overview',
            },
            {
              label: 'Package Management',
              to: '/cli/package-management',
            },
            {
              label: 'Publishing & Lifecycle',
              to: '/cli/publishing-and-lifecycle',
            },
            {
              label: 'Channels, Orgs & Webhooks',
              to: '/cli/channels',
            },
          ],
        },
        {
          title: 'Registry',
          items: [
            {
              label: 'pkgd.cc',
              href: 'https://pkgd.cc',
            },
            {
              label: 'GitHub',
              href: 'https://github.com/cv-rf/pkgd',
            },
          ],
        },
      ],
      copyright: `Copyright © ${new Date().getFullYear()} pkgd. Built with Docusaurus.`,
    },
    prism: {
      theme: prismThemes.github,
      darkTheme: prismThemes.dracula,
      additionalLanguages: ['bash', 'json', 'yaml', 'toml'],
    },
  } satisfies Preset.ThemeConfig,
};

export default config;
