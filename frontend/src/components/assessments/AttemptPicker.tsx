import { Box, MenuItem, TextField, Typography } from '@mui/material';
import { useEffect, useRef, useState } from 'react';
import { formatUtcTimestamp } from '../../lib/engagementsModel';
import { listAssessmentExecutions } from '../../lib/executionsIpc';
import type { AssessmentDto, ExecutionDto } from '../../types/ipc';

export interface AttemptPickerProps {
  label: string;
  testId: string;
  assessments: readonly AssessmentDto[];
  assessmentId: string;
  /** Pre-selects an attempt once the list loads, when nothing is selected yet. */
  autoPick?: 'newest' | 'previous';
  selected: ExecutionDto | null;
  onAssessmentChange: (assessmentId: string) => void;
  onSelect: (execution: ExecutionDto | null) => void;
}

interface Loaded {
  assessmentId: string;
  items: ExecutionDto[] | null;
  error: string | null;
}

export function AttemptPicker({
  label,
  testId,
  assessments,
  assessmentId,
  autoPick,
  selected,
  onAssessmentChange,
  onSelect,
}: AttemptPickerProps) {
  const [loaded, setLoaded] = useState<Loaded | null>(null);
  const onSelectRef = useRef(onSelect);
  const selectedRef = useRef(selected);
  useEffect(() => {
    onSelectRef.current = onSelect;
    selectedRef.current = selected;
  });

  useEffect(() => {
    if (!assessmentId) return;
    let cancelled = false;
    void (async () => {
      try {
        const resp = await listAssessmentExecutions(assessmentId, 100, 0);
        if (cancelled) return;
        setLoaded({ assessmentId, items: resp.items, error: null });
        if (autoPick && selectedRef.current === null && resp.items.length > 0) {
          const pick = autoPick === 'newest' ? resp.items[0] : (resp.items[1] ?? resp.items[0]);
          onSelectRef.current(pick ?? null);
        }
      } catch (err) {
        if (cancelled) return;
        setLoaded({
          assessmentId,
          items: null,
          error: err instanceof Error ? err.message : 'Unable to load attempts.',
        });
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [assessmentId, autoPick]);

  const current = loaded?.assessmentId === assessmentId ? loaded : null;
  const loading = assessmentId !== '' && current === null;
  const attempts = current?.items ?? [];

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', gap: '12px' }} data-testid={testId}>
      <Typography variant="eyebrow">{label}</Typography>
      <TextField
        select
        size="small"
        label="Assessment"
        value={assessments.some((a) => a.id === assessmentId) ? assessmentId : ''}
        onChange={(e) => {
          onAssessmentChange(e.target.value);
          onSelect(null);
        }}
        slotProps={{ htmlInput: { 'data-testid': `${testId}-assessment` } }}
      >
        {assessments.map((a) => (
          <MenuItem key={a.id} value={a.id}>
            {a.name}
          </MenuItem>
        ))}
      </TextField>
      <TextField
        select
        size="small"
        label="Attempt"
        value={selected && attempts.some((x) => x.id === selected.id) ? selected.id : ''}
        disabled={!assessmentId || loading || attempts.length === 0}
        onChange={(e) => onSelect(attempts.find((x) => x.id === e.target.value) ?? null)}
        helperText={
          !assessmentId
            ? 'Choose an assessment first.'
            : loading
              ? 'Loading attempts...'
              : current?.error
                ? current.error
                : attempts.length === 0
                  ? 'This assessment has no attempts yet.'
                  : undefined
        }
        error={Boolean(current?.error)}
        slotProps={{ htmlInput: { 'data-testid': `${testId}-attempt` } }}
      >
        {attempts.map((x) => (
          <MenuItem key={x.id} value={x.id}>
            {`#${x.attemptNumber} · ${x.status.toUpperCase()} · ${formatUtcTimestamp(x.createdAt)}`}
          </MenuItem>
        ))}
      </TextField>
    </Box>
  );
}
