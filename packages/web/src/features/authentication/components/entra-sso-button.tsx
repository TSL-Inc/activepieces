import { t } from 'i18next';

import { Button } from '@/components/ui/button';

export function EntraSsoButton() {
  return (
    <Button
      type="button"
      variant="outline"
      size="lg"
      className="w-full rounded-xl font-normal"
      data-testid="entra-sso-button"
      onClick={() => window.location.assign('/api/v1/authn/entra/authorize')}
    >
      <svg
        aria-hidden="true"
        viewBox="0 0 21 21"
        width="18"
        height="18"
        className="mr-2 shrink-0"
      >
        <rect x="1" y="1" width="9" height="9" fill="#f25022" />
        <rect x="11" y="1" width="9" height="9" fill="#7fba00" />
        <rect x="1" y="11" width="9" height="9" fill="#00a4ef" />
        <rect x="11" y="11" width="9" height="9" fill="#ffb900" />
      </svg>
      {t('Continue with Microsoft')}
    </Button>
  );
}
