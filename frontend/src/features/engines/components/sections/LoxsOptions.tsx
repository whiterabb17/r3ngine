import React from 'react';
import { Box, Checkbox, FormControlLabel, Grid, TextField, Typography } from '@mui/material';
import type { LoxsConfig } from '../../types/engineConfig';
import { BoundedNumberField } from '../shared/BoundedNumberField';
import { useScannerOptionStyles } from './scannerOptionStyles';

type LoxsModeSwitch =
  | 'scan_lfi'
  | 'scan_or'
  | 'scan_sqli'
  | 'scan_xss'
  | 'scan_crlf';

const MODE_SWITCHES: readonly (readonly [LoxsModeSwitch, string])[] = [
  ['scan_lfi', 'LFI'],
  ['scan_or', 'Open Redirect'],
  ['scan_sqli', 'SQLi (time-based)'],
  ['scan_xss', 'XSS'],
  ['scan_crlf', 'CRLF'],
];

interface Props {
  config: LoxsConfig;
  onChange: (next: LoxsConfig) => void;
}

/** `vulnerability_scan.loxs` — SCAN & REMEDIATE (no exploit payloads in DB). */
export const LoxsOptions: React.FC<Props> = ({ config, onChange }) => {
  const { fieldSx, chkSx, subSectionSx } = useScannerOptionStyles();
  const set = (patch: Partial<LoxsConfig>) => onChange({ ...config, ...patch });
  const setPayload = (key: keyof LoxsConfig['payloads'], value: string) =>
    set({ payloads: { ...config.payloads, [key]: value } });

  return (
    <Box sx={subSectionSx}>
      <Typography variant="caption" sx={{ color: 'text.secondary', display: 'block', mb: 1 }}>
        Loxs Options (scan &amp; remediate — findings store status and hardening only)
      </Typography>
      <Grid container spacing={0} sx={{ mb: 1 }}>
        {MODE_SWITCHES.map(([field, label]) => (
          <Grid key={field} size={{ xs: 12, sm: 6 }}>
            <FormControlLabel
              control={
                <Checkbox
                  checked={config[field]}
                  size="small"
                  onChange={(e) => set({ [field]: e.target.checked })}
                  sx={chkSx}
                />
              }
              label={<Typography variant="body2">{label}</Typography>}
            />
          </Grid>
        ))}
      </Grid>
      <Grid container spacing={2}>
        <Grid size={{ xs: 6, sm: 3 }}>
          <BoundedNumberField
            label="Threads"
            value={config.threads}
            min={1}
            max={20}
            onChange={(v) => set({ threads: v })}
            sx={fieldSx}
          />
        </Grid>
        <Grid size={{ xs: 6, sm: 3 }}>
          <TextField
            label="XSS timeout (s)"
            type="number"
            size="small"
            fullWidth
            value={config.timeout}
            onChange={(e) => {
              const n = Number(e.target.value);
              if (Number.isFinite(n)) set({ timeout: Math.min(30, Math.max(0.1, n)) });
            }}
            slotProps={{ htmlInput: { min: 0.1, max: 30, step: 0.1 } }}
            sx={fieldSx}
          />
        </Grid>
        <Grid size={{ xs: 6, sm: 3 }}>
          <TextField
            label="SQLi threshold (s)"
            type="number"
            size="small"
            fullWidth
            value={config.sqli_threshold}
            onChange={(e) => {
              const n = Number(e.target.value);
              if (Number.isFinite(n)) set({ sqli_threshold: Math.min(60, Math.max(1, n)) });
            }}
            slotProps={{ htmlInput: { min: 1, max: 60, step: 1 } }}
            sx={fieldSx}
          />
        </Grid>
        <Grid size={{ xs: 12, sm: 6 }}>
          <TextField
            label="Cookie (SQLi)"
            size="small"
            fullWidth
            value={config.cookie}
            onChange={(e) => set({ cookie: e.target.value })}
            sx={fieldSx}
          />
        </Grid>
        <Grid size={{ xs: 12, sm: 6 }}>
          <TextField
            label="LFI success criteria"
            size="small"
            fullWidth
            value={config.lfi_success_criteria}
            onChange={(e) => set({ lfi_success_criteria: e.target.value })}
            helperText="Comma-separated body patterns"
            sx={fieldSx}
          />
        </Grid>
        {(['lfi', 'or', 'sqli', 'xss'] as const).map((key) => (
          <Grid key={key} size={{ xs: 12, sm: 6 }}>
            <TextField
              label={`${key.toUpperCase()} payload path`}
              size="small"
              fullWidth
              value={config.payloads[key]}
              onChange={(e) => setPayload(key, e.target.value.trim())}
              helperText="Empty uses bundled loxs payloads"
              sx={fieldSx}
            />
          </Grid>
        ))}
      </Grid>
    </Box>
  );
};
