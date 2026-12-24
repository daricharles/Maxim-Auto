import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  CardHeader,
  FormControl,
  FormLabel,
  Radio,
  RadioGroup,
  Typography,
} from '@mui/material';
import type { ChangeEvent, ReactNode } from 'react';
import {
  IconAlertTriangle,
  IconDeviceDesktop,
  IconInfoCircle,
  IconMoon,
  IconSun,
} from '../components/Icons';
import { PageHeader } from '../components/PageHeader';
import { LLMProvidersCard } from '../components/settings/LLMProvidersCard';
import { ReportDestinationCard } from '../components/settings/ReportDestinationCard';
import { StatusBadge } from '../components/StatusBadge';
import type { CrystallineTint } from '../theme/crystallineMuiTheme.js';
import { useAppTheme } from '../theme/ThemeProvider';
import type { ThemePreference } from '../types/ipc';

interface ThemeOptionMeta {
  value: ThemePreference;
  label: string;
  description: string;
  icon: ReactNode;
}

export function SettingsPage() {
  const {
    preference,
    systemMode,
    syncStatus,
    hasCookiePreference,
    syncError,
    setPreference,
    retrySave,
  } = useAppTheme();

  const options: readonly ThemeOptionMeta[] = [
    {
      value: 'system',
      label: 'System',
      description: `Follow your operating system appearance automatically (currently ${systemMode === 'dark' ? 'Dark' : 'Light'}).`,
      icon: <IconDeviceDesktop />,
    },
    {
      value: 'light',
      label: 'Light',
      description: 'Always render the Crystalline light workspace surfaces and palette.',
      icon: <IconSun />,
    },
    {
      value: 'dark',
      label: 'Dark',
      description: 'Always render the Crystalline dark workspace surfaces and palette.',
      icon: <IconMoon />,
    },
  ];

  const handleThemeChange = (event: ChangeEvent<HTMLInputElement>) => {
    const next = event.target.value;
    if (next === 'system' || next === 'light' || next === 'dark') {
      setPreference(next);
    }
  };

  const statusBadge: { label: string; tint: CrystallineTint } =
    syncStatus === 'saving'
      ? { label: 'Saving...', tint: 'indigo' }
      : syncStatus === 'saved'
        ? { label: 'Saved in Database', tint: 'mint' }
        : syncStatus === 'error'
          ? { label: 'Save Failed', tint: 'amber' }
          : hasCookiePreference
            ? { label: 'Cookie Only', tint: 'slate' }
            : { label: 'Session Default', tint: 'slate' };

  return (
    <Box>
      <PageHeader
        eyebrow="Configuration"
        title="Settings"
        description="Configure durable local desktop preferences persisted through the local CyberSentinelAI backend."
      />

      <Card sx={{ mb: '24px' }} data-testid="settings-appearance-card">
        <CardHeader
          title="Appearance"
          subheader="Choose how CyberSentinelAI selects light or dark surfaces across application restarts"
          sx={{
            flexDirection: { xs: 'column', sm: 'row' },
            alignItems: { xs: 'flex-start', sm: 'center' },
            gap: '12px',
            '& .MuiCardHeader-action': {
              m: 0,
              alignSelf: { xs: 'flex-start', sm: 'center' },
            },
          }}
          action={
            <Box
              role="status"
              aria-live="polite"
              data-testid="theme-sync-status"
              sx={{ display: 'inline-flex', alignItems: 'center' }}
            >
              <StatusBadge label={statusBadge.label} tint={statusBadge.tint} size="small" />
            </Box>
          }
        />

        <CardContent>
          <FormControl component="fieldset" fullWidth>
            <FormLabel
              component="legend"
              id="theme-preference-label"
              sx={{ mb: '14px', display: 'block' }}
            >
              Theme Preference
            </FormLabel>

            <RadioGroup
              aria-labelledby="theme-preference-label"
              name="theme-preference"
              value={preference}
              onChange={handleThemeChange}
              sx={{
                display: 'grid',
                gridTemplateColumns: { xs: '1fr', md: 'repeat(3, minmax(0, 1fr))' },
                gap: '16px',
              }}
            >
              {options.map((option) => {
                const selected = preference === option.value;
                return (
                  <Box
                    key={option.value}
                    component="label"
                    data-testid={`theme-option-${option.value}`}
                    data-selected={selected ? 'true' : 'false'}
                    sx={(theme) => ({
                      display: 'flex',
                      flexDirection: 'column',
                      gap: '10px',
                      p: '16px',
                      borderRadius: '12px',
                      cursor: 'pointer',
                      border: '1px solid',
                      borderColor: selected
                        ? theme.palette.crystalline['color-brand-indigo']
                        : theme.palette.divider,
                      backgroundColor: selected
                        ? theme.palette.crystalline['color-surface-active']
                        : theme.palette.crystalline['color-surface-subtle'],
                      transition: 'border-color 0.15s ease, background-color 0.15s ease',
                      '&:hover': {
                        backgroundColor: selected
                          ? theme.palette.crystalline['color-surface-active']
                          : theme.palette.crystalline['color-surface-hover'],
                      },
                      '&:has(input:focus-visible)': {
                        outline: 'none',
                        boxShadow: `0 0 0 3px ${theme.palette.crystalline['color-focus-ring']}`,
                      },
                    })}
                  >
                    <Box
                      sx={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        gap: '8px',
                      }}
                    >
                      <Box sx={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
                        <Box
                          sx={{
                            width: 32,
                            height: 32,
                            borderRadius: '8px',
                            display: 'inline-flex',
                            alignItems: 'center',
                            justifyContent: 'center',
                            color: selected ? 'primary.light' : 'text.secondary',
                            '& svg': { width: 18, height: 18 },
                          }}
                        >
                          {option.icon}
                        </Box>
                        <Typography
                          component="span"
                          sx={{ fontSize: 15, fontWeight: 700, color: 'text.primary' }}
                        >
                          {option.label}
                        </Typography>
                      </Box>

                      <Radio
                        value={option.value}
                        checked={selected}
                        size="small"
                        slotProps={{
                          input: {
                            'aria-label': `${option.label} theme`,
                          },
                        }}
                        sx={{ p: '4px' }}
                      />
                    </Box>

                    <Typography variant="body2" sx={{ color: 'text.secondary', lineHeight: 1.45 }}>
                      {option.description}
                    </Typography>

                    <Box sx={{ mt: 'auto', pt: '4px', display: 'flex', alignItems: 'center', gap: '8px' }}>
                      {selected ? (
                        <StatusBadge label="Selected" tint="indigo" size="small" />
                      ) : (
                        <Typography variant="caption" sx={{ color: 'text.disabled' }}>
                          Click or press Space to select
                        </Typography>
                      )}
                    </Box>
                  </Box>
                );
              })}
            </RadioGroup>
          </FormControl>

          <Box sx={{ mt: '20px', display: 'flex', flexDirection: 'column', gap: '12px' }}>
            {syncStatus === 'saving' ? (
              <Typography
                role="status"
                aria-live="polite"
                variant="caption"
                sx={{ color: 'text.secondary' }}
              >
                Theme applied immediately for this session. Saving preference to the local SQLite
                database...
              </Typography>
            ) : null}

            {syncStatus === 'saved' ? (
              <Typography
                role="status"
                aria-live="polite"
                variant="caption"
                sx={{ color: 'text.secondary' }}
              >
                Confirmed persisted in the local SQLite database and mirrored in the startup theme
                cookie.
              </Typography>
            ) : null}

            {syncStatus === 'idle' ? (
              <Typography
                role="status"
                aria-live="polite"
                variant="caption"
                sx={{ color: 'text.secondary' }}
              >
                {hasCookiePreference
                  ? 'Active from the local theme cookie for this session. Not yet confirmed saved in the SQLite database.'
                  : 'Using the default System appearance for this session. Choose an option to save it to the local SQLite database.'}
              </Typography>
            ) : null}

            {syncStatus === 'error' ? (
              <Alert
                severity="warning"
                icon={<IconAlertTriangle />}
                action={
                  <Button
                    variant="outlined"
                    size="small"
                    onClick={() => {
                      void retrySave();
                    }}
                  >
                    Retry Save
                  </Button>
                }
              >
                <Typography variant="body2" sx={{ color: 'inherit', fontWeight: 600 }}>
                  Applied for this session — database save failed
                </Typography>
                <Typography variant="caption" sx={{ color: 'inherit', display: 'block', mt: '2px' }}>
                  {syncError ??
                    'Theme is active in this session and stored in the theme cookie, but could not be persisted to SQLite.'}{' '}
                  Retry now or wait for automatic recovery when the local backend becomes ready.
                </Typography>
              </Alert>
            ) : null}
          </Box>
        </CardContent>
      </Card>

      <ReportDestinationCard />

      <LLMProvidersCard />

      <Alert severity="info" icon={<IconInfoCircle />}>
        <Typography variant="body2" sx={{ color: 'inherit', fontWeight: 600 }}>
          Additional workspace settings planned for later phases
        </Typography>
        <Typography variant="caption" sx={{ color: 'inherit', display: 'block', mt: '2px' }}>
          LLM proxy provider configuration and engagement policy defaults will be added in subsequent phases.
        </Typography>
      </Alert>
    </Box>
  );
}
