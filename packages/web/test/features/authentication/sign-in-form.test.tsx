/**
 * @vitest-environment jsdom
 */
/* eslint-disable jest-dom/prefer-in-document -- @testing-library/jest-dom is not a dependency of packages/web */
import { ApFlagId } from '@activepieces/shared';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor } from '@testing-library/react';
import * as React from 'react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const exchangeEntraCode = vi.hoisted(() => vi.fn());
const saveResponse = vi.hoisted(() => vi.fn());
const redirectAfterLogin = vi.hoisted(() => vi.fn());
const internalErrorToast = vi.hoisted(() => vi.fn());
const mockFlags = vi.hoisted<Record<string, unknown>>(() => ({}));

vi.mock('i18next', () => ({ t: (key: string) => key }));

vi.mock('motion/react', () => ({
  AnimatePresence: ({ children }: React.PropsWithChildren) => <>{children}</>,
  motion: {
    div: ({ children, className }: React.ComponentProps<'div'>) => (
      <div className={className}>{children}</div>
    ),
  },
}));

vi.mock('@/api/authentication-api', () => ({
  authenticationApi: {
    exchangeEntraCode,
    signIn: vi.fn(),
    signUp: vi.fn(),
    requestEmailCode: vi.fn(),
    verifyEmailCode: vi.fn(),
  },
}));

vi.mock('@/components/providers/telemetry-provider', () => ({
  useTelemetry: () => ({ capture: vi.fn() }),
}));

vi.mock('@/hooks/flags-hooks', () => ({
  flagsHooks: {
    useFlag: (flagId: ApFlagId) => ({
      data: mockFlags[flagId],
    }),
    useWebsiteBranding: () => ({ websiteName: 'Activepieces' }),
  },
}));

vi.mock('@/lib/authentication-session', () => ({
  authenticationSession: {
    isOnboarding: () => false,
    saveResponse,
    clearSession: vi.fn(),
  },
}));

vi.mock('@/lib/navigation-utils', () => ({
  FROM_QUERY_PARAM: 'from',
  pendingRedirect: { remember: vi.fn() },
  useRedirectAfterLogin: () => redirectAfterLogin,
}));

vi.mock('@/components/ui/sonner', () => ({
  internalErrorToast,
}));

vi.mock('@/components/custom/full-logo', () => ({ FullLogo: () => null }));

vi.mock(
  '@/features/authentication/components/auth-landing/turnstile-widget',
  () => ({ TurnstileWidget: () => null, useTurnstileSiteKey: () => null }),
);

vi.mock('@/features/authentication/components/third-party-logins', () => ({
  ThirdPartyLogin: () => null,
  useShowThirdPartyProviders: () => false,
  useThirdPartyAvailability: () => ({
    google: false,
    saml: false,
    samlIsCloud: false,
  }),
}));

vi.mock('@/features/authentication/hooks/use-start-saml-login', () => ({
  useStartSamlLogin: () => vi.fn(),
}));

import { AuthDrawerBody } from '@/features/authentication/components/auth-landing/auth-drawer-body';
import { SignInForm } from '@/features/authentication/components/sign-in-form';

function renderWithProviders(
  ui: React.ReactNode,
  initialEntries: string[] = ['/sign-in'],
) {
  return render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { mutations: { retry: false } } })
      }
    >
      <MemoryRouter initialEntries={initialEntries}>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  vi.stubGlobal(
    'ResizeObserver',
    class {
      observe() {}
      disconnect() {}
    },
  );
  Object.keys(mockFlags).forEach((key) => {
    delete mockFlags[key];
  });
  mockFlags[ApFlagId.ENTRA_SSO_ENABLED] = true;
  mockFlags[ApFlagId.PASSWORD_AUTH_DISABLED] = true;
  mockFlags[ApFlagId.EMAIL_AUTH_ENABLED] = true;
  mockFlags[ApFlagId.USER_CREATED] = true;

  exchangeEntraCode.mockReset();
  saveResponse.mockReset();
  redirectAfterLogin.mockReset();
  internalErrorToast.mockReset();
});

describe('Entra SSO UI & Exchange Handoff', () => {
  it('renders only Continue with Microsoft and hides password/signup UI when ENTRA_SSO_ENABLED=true and PASSWORD_AUTH_DISABLED=true', () => {
    renderWithProviders(<AuthDrawerBody initialMode="signin" />);

    expect(screen.getByText('Continue with Microsoft')).toBeTruthy();
    expect(screen.queryByTestId('sign-in-email')).toBeNull();
    expect(screen.queryByTestId('sign-in-password')).toBeNull();
    expect(screen.queryByTestId('auth-email')).toBeNull();
    expect(screen.queryByTestId('auth-use-password')).toBeNull();
    expect(screen.queryByTestId('auth-switch-mode')).toBeNull();
  });

  it('renders Continue with Microsoft alongside password form in SignInForm when PASSWORD_AUTH_DISABLED=false', () => {
    mockFlags[ApFlagId.PASSWORD_AUTH_DISABLED] = false;

    renderWithProviders(<SignInForm defaultEmail="" onRefused={vi.fn()} />);

    expect(screen.getByText('Continue with Microsoft')).toBeTruthy();
    expect(screen.getByTestId('sign-in-email')).toBeTruthy();
    expect(screen.getByTestId('sign-in-password')).toBeTruthy();
  });

  it('exchanges ?entraExchange= once even under React StrictMode, strips query param, saves response, and redirects', async () => {
    const authResponse = {
      id: 'user-1',
      email: 'ada@tridentspatial.com',
      token: 'jwt-token',
      projectId: 'proj-1',
      platformId: 'plat-1',
      platformRole: 'ADMIN',
      status: 'ACTIVE',
      externalId: null,
      firstName: 'Ada',
      lastName: 'Lovelace',
      trackEvents: false,
      newsLetter: false,
      verified: true,
    };
    exchangeEntraCode.mockResolvedValue(authResponse);
    window.history.replaceState(null, '', '/sign-in?entraExchange=abc123code');
    const replaceStateSpy = vi.spyOn(window.history, 'replaceState');

    renderWithProviders(
      <React.StrictMode>
        <AuthDrawerBody initialMode="signin" />
      </React.StrictMode>,
      ['/sign-in?entraExchange=abc123code'],
    );

    await waitFor(() => {
      expect(exchangeEntraCode).toHaveBeenCalledTimes(1);
    });
    expect(exchangeEntraCode).toHaveBeenCalledWith('abc123code');
    await waitFor(() => {
      expect(saveResponse).toHaveBeenCalledWith(authResponse, false);
    });
    expect(redirectAfterLogin).toHaveBeenCalledTimes(1);
    expect(replaceStateSpy).toHaveBeenCalled();
    expect(window.location.search).not.toContain('entraExchange');
    replaceStateSpy.mockRestore();
  });

  it('shows error toast and strips ?entraExchange= when exchange fails', async () => {
    exchangeEntraCode.mockRejectedValue(new Error('invalid exchange code'));
    window.history.replaceState(null, '', '/sign-in?entraExchange=badcode123');

    renderWithProviders(<AuthDrawerBody initialMode="signin" />, [
      '/sign-in?entraExchange=badcode123',
    ]);

    await waitFor(() => {
      expect(internalErrorToast).toHaveBeenCalledTimes(1);
    });
    expect(saveResponse).not.toHaveBeenCalled();
    expect(redirectAfterLogin).not.toHaveBeenCalled();
    expect(window.location.search).not.toContain('entraExchange');
  });
});
