import React from 'react';
import { Grid, TextField, FormControlLabel, Switch, Typography, Chip, Stack } from '@mui/material';
import type { OsintConfig } from '../../types/engineConfig';
import { SectionCard } from '../shared/SectionCard';
import { ChipSelect } from '../shared/ChipSelect';
import { TagInput } from '../shared/TagInput';
import { OsintToolsFields } from './OsintToolsFields';
import { OsintGithubFields } from './OsintGithubFields';
import { getFieldSx } from '../../../../theme/semanticColors';
import { useThemeTokens } from '../../../../theme/useThemeTokens';

const DISCOVER_OPTIONS = ['emails', 'metainfo', 'employees'];
const DORK_OPTIONS = [
  'login_pages', 'admin_panels', 'dashboard_pages', 'stackoverflow', 'social_media',
  'project_management', 'code_sharing', 'config_files', 'jenkins', 'wordpress_files',
  'php_error', 'exposed_documents', 'db_files', 'git_exposed',
];
/** Optional categorized pack on top of the free cascade. */
const DORK_ENGINE_OPTIONS = ['dorks_hunter'];

interface Props {
  config: OsintConfig;
  enabled: boolean;
  onToggle: (v: boolean) => void;
  onChange: (p: Partial<OsintConfig>) => void;
}

export const OsintSection: React.FC<Props> = ({ config, enabled, onToggle, onChange }) => {
  const { tokens, isLight } = useThemeTokens();
  const fieldSx = getFieldSx(isLight, tokens);
  const ruleCount = config.custom_dork_rules.length;

  return (
    <SectionCard
      title="OSINT"
      description="Runs in parallel with subdomain discovery (Tier 1)."
      enabled={enabled}
      onToggle={onToggle}
    >
      <ChipSelect
        label="Discover"
        options={DISCOVER_OPTIONS}
        value={config.discover}
        onChange={(v) => onChange({ discover: v })}
      />
      <FormControlLabel
        control={
          <Switch
            checked={config.dork_engine_enabled}
            onChange={(e) => onChange({ dork_engine_enabled: e.target.checked })}
            size="small"
          />
        }
        label={
          <Typography variant="body2">
            Custom dork engine (SearXNG + xnldorker free cascade; paid SERP when keys exist)
          </Typography>
        }
      />
      {!config.dork_engine_enabled && (
        <Typography variant="caption" sx={{ color: tokens.text.secondary, display: 'block', mb: 1 }}>
          Dork categories and custom dorks are ignored while the engine is off.
        </Typography>
      )}
      <Stack direction="row" spacing={1} sx={{ mb: 1, flexWrap: 'wrap', gap: 1 }}>
        <Chip
          size="small"
          label={config.dork_engine_enabled ? 'Dork engine on' : 'Dork engine off'}
          color={config.dork_engine_enabled ? 'success' : 'default'}
          variant="outlined"
        />
        <Chip
          size="small"
          label={config.dork_engine_free_cascade ? 'Free cascade ready' : 'Free cascade off'}
          variant="outlined"
        />
        <Chip size="small" label="SearXNG optional" variant="outlined" />
        <Chip size="small" label="Paid keys optional" variant="outlined" />
      </Stack>
      <ChipSelect
        label="Search Dork Categories"
        options={DORK_OPTIONS}
        value={config.dorks}
        onChange={(v) => onChange({ dorks: v })}
      />
      <FormControlLabel
        control={
          <Switch
            checked={config.dork_engine_free_cascade}
            onChange={(e) => onChange({ dork_engine_free_cascade: e.target.checked })}
            size="small"
            disabled={!config.dork_engine_enabled}
          />
        }
        label={<Typography variant="body2">Free cascade without paid API keys</Typography>}
      />
      <ChipSelect
        label="Extra Dork Packs"
        options={DORK_ENGINE_OPTIONS}
        value={config.dork_engines}
        onChange={(v) => onChange({ dork_engines: v })}
        helperText="Optional dorks_hunter categorized pack. xnldorker is built into the free cascade."
      />
      <TagInput
        label="Custom Dorks"
        value={config.custom_dorks}
        onChange={(v) => onChange({ custom_dorks: v })}
        placeholder="site:_target_ ext:php"
        helperText={
          !config.dork_engine_enabled
            ? 'Ignored while the dork engine is off.'
            : ruleCount > 0
              ? `Structured lookup_site dorks kept from the YAML: ${ruleCount}. Edit them in the YAML tab.`
              : undefined
        }
      />
      <Grid container spacing={2}>
        <Grid size={{ xs: 12, sm: 6 }}>
          <TextField
            label="Documents Limit"
            type="number"
            size="small"
            fullWidth
            disabled={!config.discover.includes('metainfo')}
            value={config.documents_limit}
            onChange={(e) => onChange({ documents_limit: Math.max(1, Number(e.target.value)) })}
            slotProps={{ htmlInput: { min: 1 } }}
            helperText="Documents inspected by the metainfo lookup"
            sx={fieldSx}
          />
        </Grid>
        <Grid size={{ xs: 12, sm: 6 }}>
          <TextField
            label="Max Dork Queries / Scan"
            type="number"
            size="small"
            fullWidth
            disabled={!config.dork_engine_enabled}
            value={config.dork_engine_max_queries}
            onChange={(e) => onChange({ dork_engine_max_queries: Math.max(1, Number(e.target.value)) })}
            slotProps={{ htmlInput: { min: 1 } }}
            helperText="Budget cap so autogenerate cannot explode volume"
            sx={fieldSx}
          />
        </Grid>
      </Grid>
      <OsintToolsFields config={config} onChange={onChange} />
      <OsintGithubFields config={config} onChange={onChange} />
    </SectionCard>
  );
};
