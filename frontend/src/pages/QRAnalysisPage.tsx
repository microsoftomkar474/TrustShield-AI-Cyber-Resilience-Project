/**
 * QRAnalysisPage — QR code security scan workflow (Final Phase 2-5)
 *
 * Unified 0-100 score, Safe/Low/Medium/High labels, parsed UPI fields,
 * plain-language verdict, and complete PDF report (single-column detail rows
 * so values never drop in PDF viewers).
 */
import { useState, useRef } from 'react';
import { analyseQR, generateReport } from '../services/api';
import { jsPDF } from 'jspdf';
import autoTable from 'jspdf-autotable';

const ACCEPTED = '.png,.jpg,.jpeg,.webp,.pdf';
const MAX_SIZE = 20 * 1024 * 1024;

const PAYLOAD_LABELS: Record<string, string> = {
  url: 'Website Link (URL)',
  payment: 'Payment / UPI Request',
  wifi: 'Wi-Fi Network Credentials',
  contact: 'Contact Card (vCard / MeCard)',
  phone: 'Phone Number',
  email: 'Email Address',
  deep_link: 'Application Deep Link',
  plain_text: 'Plain Text',
};

const RISK_HELP: Record<string, string> = {
  Safe: 'No warning signs found. Still check the source before sharing information.',
  Low: 'Small warning signs found. Use normal caution.',
  Medium: 'Suspicious or sensitive content. Verify the source before acting on it.',
  High: 'Dangerous warning signs found. Do not open or interact with this QR payload.',
};

const PAYLOAD_MEANING: Record<string, string> = {
  url: 'This QR opens a website link.',
  payment: 'This QR starts a payment request. Scanning it can send money from your UPI app.',
  wifi: 'This QR joins a Wi-Fi network.',
  contact: 'This QR adds a contact card to your phone.',
  phone: 'This QR dials a phone number.',
  email: 'This QR opens an email composer.',
  deep_link: 'This QR tries to open another app on your phone.',
  plain_text: 'This QR contains plain text only. No link or payment.',
};

function labelColor(label: string): string {
  switch (label) {
    case 'High':
      return 'bg-red-600/20 text-red-300 border-red-700';
    case 'Medium':
      return 'bg-amber-600/20 text-amber-300 border-amber-700';
    case 'Low':
      return 'bg-yellow-600/20 text-yellow-200 border-yellow-700';
    default:
      return 'bg-green-600/20 text-green-300 border-green-700';
  }
}

function QrRiskBadge({ label, unclassified }: { label: string; unclassified?: boolean }) {
  if (unclassified) {
    return (
      <span className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1 text-xs font-semibold text-slate-300">
        Unclassified
      </span>
    );
  }
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-lg border px-3 py-1 text-xs font-semibold ${labelColor(label)}`}
    >
      {label} Risk
    </span>
  );
}

function QrScoreBar({ score }: { score: number }) {
  const pct = Math.max(0, Math.min(100, score));
  return (
    <div className="w-full">
      <div className="flex items-center justify-between text-xs text-slate-400 mb-1">
        <span>Risk Score</span>
        <span className="font-semibold text-slate-200">{pct} / 100</span>
      </div>
      <div className="h-2 w-full rounded-full bg-slate-800 overflow-hidden">
        <div
          className={`h-2 rounded-full transition-all ${
            pct >= 70
              ? 'bg-red-500'
              : pct >= 45
              ? 'bg-amber-500'
              : pct >= 25
              ? 'bg-yellow-500'
              : 'bg-green-500'
          }`}
          style={{ width: `${pct}%` }}
        />
      </div>
      <div className="flex justify-between text-[10px] text-slate-500 mt-1">
        <span>0 — Safe</span>
        <span>25 — Low</span>
        <span>45 — Medium</span>
        <span>70 — High</span>
        <span>100 — Max</span>
      </div>
    </div>
  );
}

interface UpiFields {
  pa: string;
  pn: string;
  am: string;
  tn: string;
  has_pa: boolean;
  has_pn: boolean;
  has_am: boolean;
  amount_valid: boolean;
  raw_am: string;
}

interface QRResult {
  index: number;
  source_page: number | null;
  payload_type: string;
  extracted: string;
  parsed_fields: UpiFields | null;
  risk_level: string;
  risk_score: number;
  unclassified?: boolean;
  score_breakdown: Array<{
    code: string;
    description: string;
    points: number | null;
    severity: string;
  }>;
  indicators: Array<{
    code: string;
    description: string;
    risk_contribution: string;
    points?: number;
    matched_text?: string;
  }>;
  recommendations: string[];
}

interface QRResponse {
  report_id: string;
  generated_at: string;
  scan_type: string;
  status: string;
  module: string;
  file_info: { filename: string; size_bytes: number };
  qr_detected: boolean;
  qr_count: number;
  results: QRResult[];
  overall_label: string;
  overall_score: number;
  label: string;
  score: number;
  error?: string;
  error_message?: string;
  limitations: string;
}

function LoadingState() {
  return (
    <div className="glass-panel p-8 text-center animate-fade-in">
      <div className="relative inline-block mb-6">
        <div className="w-16 h-16 border-2 border-shield-accent/20 rounded-full" />
        <div className="absolute inset-0 w-16 h-16 border-2 border-transparent border-t-shield-accent rounded-full animate-spin" />
      </div>
      <h3 className="text-lg font-semibold text-slate-200 mb-2">Decoding QR code...</h3>
      <p className="text-slate-400 text-sm">
        Extracting payloads from your file and analysing them for threats.
      </p>
    </div>
  );
}

export default function QRAnalysisPage() {
  const [file, setFile] = useState<File | null>(null);
  const [data, setData] = useState<QRResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);

  function handleFileChange(e: React.ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0] || null;
    setError(null);
    setData(null);
    if (f && f.size > MAX_SIZE) {
      setError('File too large. Maximum size is 20MB.');
      setFile(null);
      return;
    }
    setFile(f);
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!file) return;

    setLoading(true);
    setError(null);
    setData(null);
    try {
      const result = await analyseQR(file);
      setData(result);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'An unexpected error occurred.');
    } finally {
      setLoading(false);
    }
  }

  function handleReset() {
    setFile(null);
    setData(null);
    setError(null);
    if (inputRef.current) inputRef.current.value = '';
  }

  async function handleDownloadReport() {
    if (!data) return;
    try {
      const scanData = {
        label: data.overall_label,
        score: data.overall_score,
        evidence: data.results.flatMap((r) => r.indicators),
        recommendations: data.results.flatMap((r) => r.recommendations),
        threat_intelligence: [],
      };
      const result = await generateReport('qr' as any, scanData);
      const report = result.report_data;

      const doc = new jsPDF({ unit: 'mm', format: 'a4' });
      const pageWidth = doc.internal.pageSize.getWidth();
      const margin = 12;
      const usableWidth = pageWidth - margin * 2;

      // Header
      doc.setFontSize(18);
      doc.setTextColor(20, 20, 20);
      doc.text('TrustShield AI — QR Code Security Report', margin, 18);

      doc.setFontSize(9);
      doc.setTextColor(90, 90, 90);
      doc.text(`Report ID: ${report.report_id}`, margin, 25);
      doc.text(`Generated At: ${new Date(report.generated_at).toLocaleString()}`, margin, 30);
      doc.text(`Scan Type: QR Code`, margin, 35);

      // Summary table (2 columns)
      autoTable(doc, {
        startY: 40,
        margin: { left: margin, right: margin },
        tableWidth: usableWidth,
        head: [['Scan Summary', 'Details']],
        body: [
          ['File Name', data.file_info.filename],
          ['File Size', `${(data.file_info.size_bytes / 1024).toFixed(1)} KB`],
          ['QR Detected', data.qr_detected ? 'Yes' : 'No'],
          ['QR Codes Found', String(data.qr_count)],
          ['Overall Risk Level', data.overall_label],
          ['Overall Risk Score', `${data.overall_score} / 100`],
          [
            'Verdict',
            `${data.overall_label} risk (${data.overall_score}/100): ${
              RISK_HELP[data.overall_label]
            }`,
          ],
          ['Note', 'This tool checks warning signs. It cannot confirm who owns the account.'],
        ],
        theme: 'grid',
        styles: { fontSize: 9, cellPadding: 3, overflow: 'linebreak' },
        columnStyles: {
          0: { cellWidth: 45, fontStyle: 'bold' },
          1: { cellWidth: usableWidth - 45 },
        },
        headStyles: { fillColor: [30, 64, 175] },
      });

      let y = (doc as any).lastAutoTable.finalY + 8;

      data.results.forEach((r, idx) => {
        const typeLabel = PAYLOAD_LABELS[r.payload_type] || r.payload_type;

        const breakdownLines =
          r.score_breakdown.length > 0
            ? r.score_breakdown
                .map((b) => {
                  const pts = b.points !== null ? ` (+${b.points})` : '';
                  return `- ${b.code}${pts}: ${b.description}`;
                })
                .join('\n')
            : '- No indicators';

        const recsLines =
          r.recommendations.length > 0
            ? r.recommendations.map((x) => `- ${x}`).join('\n')
            : '- No specific actions required';

        // Single-column detail rows so every value is embedded in cell text
        const detailRows: string[][] = [
          [`Extracted Content: ${r.extracted || '(empty)'}`],
          [`Payload Type: ${typeLabel} (${r.payload_type})`],
          [`Risk Level: ${r.risk_level}`],
          [`Risk Score: ${r.risk_score} / 100`],
          [`Source Page: ${r.source_page ? `Page ${r.source_page}` : 'N/A (image)'}`],
          [`What This Means: ${PAYLOAD_MEANING[r.payload_type] || '—'}`],
        ];

        if (r.payload_type === 'payment' && r.parsed_fields) {
          const f = r.parsed_fields;
          detailRows.push([
            `UPI Payment Details:\n` +
              `Payee ID (pa): ${f.pa}\n` +
              `Payee Name (pn): ${f.pn}\n` +
              `Amount (am): ${f.am}\n` +
              `Note (tn): ${f.tn}`,
          ]);
        }

        detailRows.push([`Why This Score:\n${breakdownLines}`]);
        detailRows.push([`Recommended Actions:\n${recsLines}`]);

        if (r.payload_type === 'payment') {
          detailRows.push([
            `Important Payment Warning: Scanning a QR to pay sends money. ` +
              `You never need to scan a QR to receive money. Never share your OTP, PIN, or CVV.`,
          ]);
        }

        if (y > 230) {
          doc.addPage();
          y = 20;
        }

        autoTable(doc, {
          startY: y,
          margin: { left: margin, right: margin },
          tableWidth: usableWidth,
          head: [[`QR Code #${idx + 1} — ${typeLabel} — ${r.risk_level} (${r.risk_score}/100)`]],
          body: detailRows,
          theme: 'grid',
          styles: { fontSize: 8.5, cellPadding: 2.5, overflow: 'linebreak' },
          headStyles: { fillColor: [30, 64, 175] },
        });

        y = (doc as any).lastAutoTable.finalY + 8;
      });

      if (y > 230) {
        doc.addPage();
        y = 20;
      }

      autoTable(doc, {
        startY: y,
        margin: { left: margin, right: margin },
        tableWidth: usableWidth,
        head: [['Limitations & Disclaimer']],
        body: [
          [
            `${data.limitations}\nThis tool checks warning signs. It cannot confirm who owns the account.`,
          ],
        ],
        theme: 'grid',
        styles: { fontSize: 8, cellPadding: 3, overflow: 'linebreak' },
        headStyles: { fillColor: [100, 100, 100] },
      });

      doc.save(`TrustShield_QR_Report_${report.report_id}.pdf`);
    } catch (err) {
      alert('Failed to generate report. Please try again.');
    }
  }

  return (
    <div className="space-y-6">
      <div className="glass-panel p-6">
        <h2 className="text-xl font-semibold text-slate-100 mb-2">QR Code Security Scanner</h2>
        <p className="text-sm text-slate-400 mb-4">
          Upload an image (PNG, JPG, JPEG, WEBP) or PDF containing a QR code. We decode it,
          identify the type of content, and check it for security risks.
        </p>

        <form onSubmit={handleSubmit} className="space-y-4">
          <input
            ref={inputRef}
            type="file"
            accept={ACCEPTED}
            onChange={handleFileChange}
            className="block w-full text-sm text-slate-300 file:mr-4 file:py-2 file:px-4 file:rounded-lg file:border-0 file:bg-blue-600 file:text-white hover:file:bg-blue-700"
          />
          {file && (
            <p className="text-xs text-slate-500">
              Selected: {file.name} ({(file.size / 1024).toFixed(1)} KB)
            </p>
          )}
          <div className="flex gap-3">
            <button
              type="submit"
              disabled={!file || loading}
              className="rounded-lg bg-blue-600 px-5 py-2 text-sm font-semibold text-white disabled:opacity-50 hover:bg-blue-700"
            >
              {loading ? 'Scanning...' : 'Scan QR Code'}
            </button>
            {(file || data || error) && (
              <button
                type="button"
                onClick={handleReset}
                className="rounded-lg border border-slate-700 px-5 py-2 text-sm text-slate-300 hover:bg-slate-800"
              >
                Reset
              </button>
            )}
          </div>
        </form>

        {error && (
          <div className="mt-4 rounded-lg border border-red-800 bg-red-950/40 p-3 text-sm text-red-300">
            {error}
          </div>
        )}
      </div>

      {loading && <LoadingState />}

      {data && !data.qr_detected && (
        <div className="glass-panel p-6 border border-yellow-700">
          <h3 className="text-lg font-semibold text-yellow-300 mb-2">No QR Code Found</h3>
          <p className="text-sm text-slate-300">
            Could not read a QR code. Try a clearer image.
          </p>
        </div>
      )}

      {data && data.qr_detected && (
        <div className="space-y-4">
          <div className="glass-panel p-6">
            <div className="flex items-center justify-between mb-2">
              <h3 className="text-lg font-semibold text-slate-100">Scan Summary</h3>
              <QrRiskBadge label={data.overall_label} />
            </div>

            <div className={`rounded-lg border p-3 mb-4 ${labelColor(data.overall_label)}`}>
              <p className="text-sm font-semibold">
                {data.overall_label} risk ({data.overall_score}/100):{' '}
                {RISK_HELP[data.overall_label]}
              </p>
              <p className="text-xs opacity-80 mt-1">
                This tool checks warning signs. It cannot confirm who owns the account.
              </p>
            </div>

            <div className="grid grid-cols-2 gap-3 text-sm">
              <div>
                <span className="text-slate-400">Report ID:</span>{' '}
                <span className="text-slate-200 font-mono">{data.report_id}</span>
              </div>
              <div>
                <span className="text-slate-400">File:</span>{' '}
                <span className="text-slate-200">{data.file_info.filename}</span>
              </div>
              <div>
                <span className="text-slate-400">QR Detected:</span>{' '}
                <span className="text-slate-200">{data.qr_detected ? 'Yes' : 'No'}</span>
              </div>
              <div>
                <span className="text-slate-400">QR Codes Found:</span>{' '}
                <span className="text-slate-200">{data.qr_count}</span>
              </div>
            </div>
            <div className="mt-4">
              <button
                onClick={handleDownloadReport}
                className="rounded-lg bg-green-600 px-4 py-2 text-sm font-semibold text-white hover:bg-green-700"
              >
                Download PDF Report
              </button>
            </div>
          </div>

          {data.results.map((r) => {
            const typeLabel = PAYLOAD_LABELS[r.payload_type] || r.payload_type;
            return (
              <div key={r.index} className="glass-panel p-6">
                <div className="flex items-center justify-between mb-3">
                  <div>
                    <h4 className="text-md font-semibold text-slate-100">
                      QR #{r.index + 1} — {typeLabel}
                      {r.source_page ? ` (PDF Page ${r.source_page})` : ''}
                    </h4>
                    <p className="text-xs text-slate-500">
                      Raw payload type: <span className="font-mono">{r.payload_type}</span>
                    </p>
                  </div>
                  <QrRiskBadge label={r.risk_level} unclassified={r.unclassified} />
                </div>

                <div className="mb-4">
                  <QrScoreBar score={r.risk_score} />
                </div>

                <div className="mb-4">
                  <p className="text-xs text-slate-400 mb-1">
                    What the QR code contains (shown as plain text — never clickable):
                  </p>
                  <pre className="rounded bg-slate-900 p-3 text-xs text-slate-200 whitespace-pre-wrap break-all font-mono">
                    {r.extracted}
                  </pre>
                </div>

                {r.payload_type === 'payment' && r.parsed_fields && (
                  <div className="mb-4 rounded-lg border border-slate-700 bg-slate-900/60 p-4">
                    <p className="text-xs text-slate-400 mb-2 font-semibold">
                      UPI Payment Details:
                    </p>
                    <div className="grid grid-cols-2 gap-2 text-sm">
                      <div>
                        <span className="text-slate-400">Payee ID (pa):</span>{' '}
                        <span className="font-mono text-slate-200">{r.parsed_fields.pa}</span>
                      </div>
                      <div>
                        <span className="text-slate-400">Payee Name (pn):</span>{' '}
                        <span className="text-slate-200">{r.parsed_fields.pn}</span>
                      </div>
                      <div>
                        <span className="text-slate-400">Amount (am):</span>{' '}
                        <span className="text-slate-200">{r.parsed_fields.am}</span>
                      </div>
                      <div>
                        <span className="text-slate-400">Note (tn):</span>{' '}
                        <span className="text-slate-200">{r.parsed_fields.tn}</span>
                      </div>
                    </div>
                  </div>
                )}

                <div className="mb-4">
                  <p className="text-xs text-slate-400 mb-1">What this means:</p>
                  <p className="text-sm text-slate-300">
                    {PAYLOAD_MEANING[r.payload_type] || 'Unknown payload type.'}
                  </p>
                </div>

                {r.score_breakdown.length > 0 && (
                  <div className="mb-4">
                    <p className="text-xs text-slate-400 mb-1">Why this score:</p>
                    <ul className="space-y-1">
                      {r.score_breakdown.map((b, idx) => (
                        <li key={idx} className="text-sm text-slate-300">
                          <span className="font-mono text-xs text-slate-500">{b.code}</span>{' '}
                          {b.points !== null && (
                            <span className="text-xs text-amber-300">+{b.points}</span>
                          )}{' '}
                          — {b.description}
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                {r.recommendations.length > 0 && (
                  <div>
                    <p className="text-xs text-slate-400 mb-1">Recommended Actions:</p>
                    <ul className="list-disc list-inside text-sm text-slate-300 space-y-1">
                      {r.recommendations.map((rec, idx) => (
                        <li key={idx}>{rec}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            );
          })}

          <div className="text-xs text-slate-500 p-4">
            <strong>Limitations:</strong> {data.limitations}
          </div>
        </div>
      )}
    </div>
  );
}