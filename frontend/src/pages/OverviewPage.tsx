import {
  Alert,
  Box,
  Button,
  Card,
  CardContent,
  CardHeader,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Typography,
} from '@mui/material';
import { useState } from 'react';
import { BackendHealthCard } from '../components/BackendHealthCard';
import { IconInfoCircle, IconPlus } from '../components/Icons';
import { PageHeader } from '../components/PageHeader';
import { StatCard } from '../components/StatCard';
import { StatusBadge } from '../components/StatusBadge';
import { MOCK_OVERVIEW_METRICS, MOCK_RECENT_ACTIVITY } from '../lib/mockOverviewData';

export function OverviewPage() {
  const [startDialogOpen, setStartDialogOpen] = useState(false);

  return (
    <Box>
      <PageHeader
        eyebrow="Workspace Overview"
        title="Overview"
        description="Local-first console for managing authorized security assessments, explicit engagement scopes, and verifiable evidence."
        action={
          <Button
            color="primary"
            startIcon={<IconPlus />}
            onClick={() => setStartDialogOpen(true)}
          >
            Start Assessment
          </Button>
        }
      />

      <BackendHealthCard />

      <Alert
        severity="info"
        icon={<IconInfoCircle />}
        sx={{ mb: '24px' }}
      >
        <Typography variant="body2" sx={{ color: 'inherit', fontWeight: 600 }}>
          Static demonstration metrics below
        </Typography>
        <Typography variant="caption" sx={{ color: 'inherit', display: 'block', mt: '2px' }}>
          Backend status above reflects live desktop readiness. Assessment, finding, target, and recent-activity placeholders below are static demonstration data and do not represent real scans or security findings.
        </Typography>
      </Alert>

      <Box
        sx={{
          display: 'grid',
          gridTemplateColumns: { xs: '1fr', md: 'repeat(3, minmax(0, 1fr))' },
          gap: '24px',
          mb: '32px',
        }}
      >
        {MOCK_OVERVIEW_METRICS.map((metric) => (
          <StatCard
            key={metric.id}
            eyebrow={metric.eyebrow}
            title={metric.title}
            value={metric.value}
            subtitle={metric.subtitle}
            badgeLabel={metric.badgeLabel}
            badgeTint={metric.badgeTint}
          />
        ))}
      </Box>

      <Card>
        <CardHeader
          title="Recent Activity"
          subheader="Sample workspace status timeline (backend audit log integration pending)"
        />
        <CardContent sx={{ p: 0, '&:last-child': { pb: 0 } }}>
          <TableContainer>
            <Table aria-label="Recent workspace activity">
              <TableHead>
                <TableRow>
                  <TableCell>Time</TableCell>
                  <TableCell>Category</TableCell>
                  <TableCell>Summary</TableCell>
                  <TableCell>Actor</TableCell>
                  <TableCell>Status</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {MOCK_RECENT_ACTIVITY.map((entry) => (
                  <TableRow key={entry.id}>
                    <TableCell sx={{ whiteSpace: 'nowrap', fontFamily: 'var(--font-mono)', fontSize: 12 }}>
                      {entry.timestamp}
                    </TableCell>
                    <TableCell sx={{ fontWeight: 600, color: 'text.primary', whiteSpace: 'nowrap' }}>
                      {entry.category}
                    </TableCell>
                    <TableCell>{entry.summary}</TableCell>
                    <TableCell sx={{ whiteSpace: 'nowrap' }}>{entry.actor}</TableCell>
                    <TableCell sx={{ whiteSpace: 'nowrap' }}>
                      <StatusBadge label={entry.statusLabel} tint={entry.statusTint} size="small" />
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </TableContainer>
        </CardContent>
      </Card>

      <Dialog
        open={startDialogOpen}
        onClose={() => setStartDialogOpen(false)}
        maxWidth="sm"
        fullWidth
      >
        <DialogTitle>Assessment Execution Not Enabled Yet</DialogTitle>
        <DialogContent>
          <Typography variant="body1" sx={{ mb: '12px' }}>
            Launching an assessment requires an authorized engagement, deterministic scope policy validation, and an isolated execution adapter.
          </Typography>
          <Typography variant="body2" color="text.secondary">
            Real scanning, target discovery, Docker execution, and LLM calls remain disabled until engagement scope policy and tool adapters are implemented in later phases.
          </Typography>
        </DialogContent>
        <DialogActions>
          <Button variant="contained" onClick={() => setStartDialogOpen(false)}>
            Close
          </Button>
        </DialogActions>
      </Dialog>
    </Box>
  );
}
