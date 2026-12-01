import type {SidebarsConfig} from '@docusaurus/plugin-content-docs';

const sidebars: SidebarsConfig = {
  docsSidebar: [
    'intro',
    {
      type: 'category',
      label: 'Getting Started',
      collapsed: false,
      items: [
        'getting-started/installation',
        'getting-started/quickstart',
      ],
    },
    {
      type: 'category',
      label: 'Guides',
      collapsed: false,
      items: [
        'guides/manifest-and-namespaces',
        'guides/signing-and-security',
        'guides/release-channels',
        'guides/ci-cd-and-orgs',
      ],
    },
    {
      type: 'category',
      label: 'CLI Reference',
      collapsed: false,
      items: [
        'cli/overview',
        'cli/package-management',
        'cli/discovery',
        'cli/publishing-and-lifecycle',
        'cli/channels',
        'cli/organizations',
        'cli/webhooks',
        'cli/account-and-signing',
      ],
    },
  ],
};

export default sidebars;
