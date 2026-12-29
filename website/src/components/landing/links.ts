import useDocusaurusContext from '@docusaurus/useDocusaurusContext';

export const QUICKSTART = '/docs/deployment/quickstart';
export const DEVELOPERZ = 'https://www.developerz.ai';

export function useRepoUrl(): string {
  return useDocusaurusContext().siteConfig.customFields?.ghUrl as string;
}
