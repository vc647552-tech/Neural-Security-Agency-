import React, { useCallback, useEffect, useState } from 'react';
import {
  LogIn,
  LogOut,
  Send,
  Shield,
  Trash2,
  UserCheck,
} from 'lucide-react';
import { signInWithPopup, signOut, User } from 'firebase/auth';
import {
  collection,
  deleteDoc,
  doc,
  getDoc,
  getDocs,
  limit,
  query,
  serverTimestamp,
  setDoc,
  Timestamp,
  where,
} from 'firebase/firestore';
import {
  auth,
  db,
  firebaseProjectId,
  googleProvider,
  handleFirestoreError,
  OperationType,
} from '../firebase';
import {
  ALLOWED_INQUIRY_PLATFORMS,
  generateSafeDocId,
  InquiryPlatform,
  validateInquiryDraft,
} from '../utils/validation';

interface SecurityReportRecord {
  id: string;
  authorId: string;
  authorLabel: string;
  sampleName: string;
  platform: string;
  verdict: 'CLEAN' | 'SUSPICIOUS' | 'MALICIOUS';
  riskScore: number;
  entropy: number;
  sha256Prefix: string;
  notes: string;
  visibility: 'public' | 'private';
  createdAtMs: number;
}

interface InquiryRecord {
  id: string;
  organization: string;
  targetPlatform: string;
  scopeSummary: string;
  status: string;
  createdAtMs: number;
}

interface PortalSectionProps {
  user: User | null;
  authReady: boolean;
  refreshSignal: number;
}

function timestampToMs(val: unknown): number {
  if (val instanceof Timestamp) return val.toMillis();
  if (val && typeof val === 'object' && 'seconds' in val) {
    return Number((val as { seconds: number }).seconds) * 1000;
  }
  return 0;
}

export const PortalSection: React.FC<PortalSectionProps> = ({
  user,
  authReady,
  refreshSignal,
}) => {
  const [authBusy, setAuthBusy] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);

  const [publicReports, setPublicReports] = useState<SecurityReportRecord[]>([]);
  const [myReports, setMyReports] = useState<SecurityReportRecord[]>([]);
  const [myInquiries, setMyInquiries] = useState<InquiryRecord[]>([]);
  const [loadingReports, setLoadingReports] = useState<boolean>(true);
  const [reportsError, setReportsError] = useState<string | null>(null);

  // Enterprise / Build Inquiry form state
  const [organization, setOrganization] = useState('');
  const [contactEmail, setContactEmail] = useState('');
  const [targetPlatform, setTargetPlatform] = useState<InquiryPlatform>('Multi-Platform C17');
  const [scopeSummary, setScopeSummary] = useState('');
  const [inquiryBusy, setInquiryBusy] = useState(false);
  const [inquiryFeedback, setInquiryFeedback] = useState<{
    type: 'success' | 'error';
    text: string;
  } | null>(null);

  useEffect(() => {
    if (user?.email && !contactEmail) {
      setContactEmail(user.email);
    }
  }, [user, contactEmail]);

  const syncUserProfile = useCallback(async (signedUser: User) => {
    const profilePath = `users/${signedUser.uid}`;
    try {
      const ref = doc(db, 'users', signedUser.uid);
      const snap = await getDoc(ref);
      if (!snap.exists()) {
        await setDoc(ref, {
          uid: signedUser.uid,
          displayName: (signedUser.displayName || 'Researcher').slice(0, 80),
          role: 'member',
          createdAt: serverTimestamp(),
          updatedAt: serverTimestamp(),
        });
      }
    } catch (error) {
      handleFirestoreError(error, OperationType.WRITE, profilePath);
    }
  }, []);

  const loadPortalData = useCallback(async () => {
    setLoadingReports(true);
    setReportsError(null);
    try {
      const pubQ = query(
        collection(db, 'securityReports'),
        where('visibility', '==', 'public'),
        limit(12)
      );
      const pubSnap = await getDocs(pubQ);
      const pubList: SecurityReportRecord[] = pubSnap.docs
        .map((d) => {
          const data = d.data();
          return {
            id: String(data.id || d.id),
            authorId: String(data.authorId || ''),
            authorLabel: String(data.authorLabel || 'Researcher'),
            sampleName: String(data.sampleName || 'sample'),
            platform: String(data.platform || 'Browser Lab'),
            verdict: (data.verdict as SecurityReportRecord['verdict']) || 'CLEAN',
            riskScore: Number(data.riskScore || 0),
            entropy: Number(data.entropy || 0),
            sha256Prefix: String(data.sha256Prefix || ''),
            notes: String(data.notes || ''),
            visibility: 'public' as const,
            createdAtMs: timestampToMs(data.createdAt),
          };
        })
        .sort((a, b) => b.createdAtMs - a.createdAtMs);
      setPublicReports(pubList);

      if (authReady && user) {
        const myRepQ = query(
          collection(db, 'securityReports'),
          where('authorId', '==', user.uid),
          limit(12)
        );
        const myRepSnap = await getDocs(myRepQ);
        const myRepList: SecurityReportRecord[] = myRepSnap.docs
          .map((d) => {
            const data = d.data();
            return {
              id: String(data.id || d.id),
              authorId: String(data.authorId || ''),
              authorLabel: String(data.authorLabel || 'You'),
              sampleName: String(data.sampleName || 'sample'),
              platform: String(data.platform || 'Browser Lab'),
              verdict: (data.verdict as SecurityReportRecord['verdict']) || 'CLEAN',
              riskScore: Number(data.riskScore || 0),
              entropy: Number(data.entropy || 0),
              sha256Prefix: String(data.sha256Prefix || ''),
              notes: String(data.notes || ''),
              visibility: (data.visibility === 'private' ? 'private' : 'public') as
                | 'public'
                | 'private',
              createdAtMs: timestampToMs(data.createdAt),
            };
          })
          .sort((a, b) => b.createdAtMs - a.createdAtMs);
        setMyReports(myRepList);

        const inqQ = query(
          collection(db, 'inquiries'),
          where('requesterUid', '==', user.uid),
          limit(10)
        );
        const inqSnap = await getDocs(inqQ);
        const inqList: InquiryRecord[] = inqSnap.docs
          .map((d) => {
            const data = d.data();
            return {
              id: String(data.id || d.id),
              organization: String(data.organization || ''),
              targetPlatform: String(data.targetPlatform || ''),
              scopeSummary: String(data.scopeSummary || ''),
              status: String(data.status || 'submitted'),
              createdAtMs: timestampToMs(data.createdAt),
            };
          })
          .sort((a, b) => b.createdAtMs - a.createdAtMs);
        setMyInquiries(inqList);
      } else {
        setMyReports([]);
        setMyInquiries([]);
      }
    } catch (error) {
      setReportsError(
        error instanceof Error ? error.message : 'Unable to load verification records.'
      );
    } finally {
      setLoadingReports(false);
    }
  }, [authReady, user]);

  useEffect(() => {
    void loadPortalData();
  }, [loadPortalData, refreshSignal]);

  const handleGoogleSignIn = async () => {
    setAuthBusy(true);
    setAuthError(null);
    try {
      const cred = await signInWithPopup(auth, googleProvider);
      await syncUserProfile(cred.user);
      await loadPortalData();
    } catch (error) {
      setAuthError(
        error instanceof Error ? error.message : 'Google sign-in was cancelled or blocked.'
      );
    } finally {
      setAuthBusy(false);
    }
  };

  const handleSignOut = async () => {
    setAuthBusy(true);
    try {
      await signOut(auth);
      setMyReports([]);
      setMyInquiries([]);
    } finally {
      setAuthBusy(false);
    }
  };

  const handleDeleteReport = async (reportId: string) => {
    if (!user) return;
    const path = `securityReports/${reportId}`;
    try {
      await deleteDoc(doc(db, 'securityReports', reportId));
      await loadPortalData();
    } catch (error) {
      handleFirestoreError(error, OperationType.DELETE, path);
    }
  };

  const handleInquirySubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setInquiryFeedback(null);

    const validation = validateInquiryDraft({
      organization,
      contactEmail,
      targetPlatform,
      scopeSummary,
    });
    if (!validation.valid) {
      setInquiryFeedback({
        type: 'error',
        text: validation.error || 'Please complete all required inquiry fields.',
      });
      return;
    }

    if (!user) {
      setInquiryFeedback({
        type: 'error',
        text: 'Please sign in with Google above before submitting an inquiry to Neural Security Agency.',
      });
      return;
    }

    setInquiryBusy(true);
    const inquiryId = generateSafeDocId('inq');
    const path = 'inquiries';
    try {
      await setDoc(doc(db, path, inquiryId), {
        id: inquiryId,
        requesterUid: user.uid,
        organization: validation.sanitized.organization,
        contactEmail: validation.sanitized.contactEmail,
        targetPlatform: validation.sanitized.targetPlatform,
        scopeSummary: validation.sanitized.scopeSummary,
        status: 'submitted',
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
      setOrganization('');
      setScopeSummary('');
      setInquiryFeedback({
        type: 'success',
        text: 'Security inquiry submitted and recorded in your private Neural Security Agency queue.',
      });
      await loadPortalData();
    } catch (error) {
      handleFirestoreError(error, OperationType.CREATE, `${path}/${inquiryId}`);
    } finally {
      setInquiryBusy(false);
    }
  };

  const visibleReports =
    user && myReports.length > 0
      ? [
          ...myReports,
          ...publicReports.filter((p) => !myReports.some((m) => m.id === p.id)),
        ]
      : publicReports;

  return (
    <section id="portal" className="py-16 lg:py-20 bg-white">
      <div className="max-w-6xl mx-auto px-6 space-y-12">
        {/* Firebase Account Bar */}
        <div className="bg-slate-50 border border-slate-200 rounded-xl p-6 flex flex-col md:flex-row md:items-center justify-between gap-6">
          <div className="space-y-1.5">
            <div className="flex items-center gap-2 text-slate-950">
              <Shield className="w-5 h-5 text-blue-700" />
              <h2 className="text-xl font-bold tracking-tight">
                Neural Security Agency Firebase Portal
              </h2>
            </div>
            <p className="text-sm text-slate-600">
              Connected to Firebase project <code className="font-mono text-xs">{firebaseProjectId}</code>.
              Sign in with Google to persist lab verification reports, record download receipts, and submit deployment
              inquiries.
            </p>
          </div>

          <div className="shrink-0 flex items-center gap-3">
            {!authReady ? (
              <span className="text-xs font-medium text-slate-500">Checking session...</span>
            ) : user ? (
              <div className="flex flex-wrap items-center gap-3">
                <div className="inline-flex items-center gap-2 text-sm font-medium text-slate-800">
                  <UserCheck className="w-4 h-4 text-emerald-700" />
                  <span>{user.displayName || user.email}</span>
                </div>
                <button
                  type="button"
                  disabled={authBusy}
                  onClick={() => void handleSignOut()}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-slate-700 bg-white border border-slate-300 rounded-lg hover:bg-slate-100 transition-colors whitespace-nowrap"
                >
                  <LogOut className="w-3.5 h-3.5" />
                  <span>Sign Out</span>
                </button>
              </div>
            ) : (
              <button
                type="button"
                disabled={authBusy}
                onClick={() => void handleGoogleSignIn()}
                className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-semibold text-white bg-blue-700 rounded-lg hover:bg-blue-800 disabled:opacity-50 transition-colors whitespace-nowrap"
              >
                <LogIn className="w-4 h-4" />
                <span>{authBusy ? 'Connecting...' : 'Sign In with Google'}</span>
              </button>
            )}
          </div>
        </div>

        {authError && (
          <p className="text-sm text-rose-700 bg-rose-50 border border-rose-200 rounded-lg px-4 py-3">
            {authError}
          </p>
        )}

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 items-start">
          {/* Verification Reports Feed */}
          <div className="lg:col-span-6 space-y-4">
            <div className="space-y-1">
              <h3 className="text-lg font-semibold text-slate-950">
                Verification Reports Ledger
              </h3>
              <p className="text-sm text-slate-600">
                Public community checks and your private Scanner Lab saves stored in Firestore.
              </p>
            </div>

            {loadingReports ? (
              <div className="border border-slate-200 rounded-xl p-6 text-sm text-slate-500">
                Loading verification reports from Firestore...
              </div>
            ) : reportsError ? (
              <div className="border border-rose-200 bg-rose-50 rounded-xl p-5 text-sm text-rose-800">
                {reportsError}
              </div>
            ) : visibleReports.length === 0 ? (
              <div className="border border-slate-200 rounded-xl p-6 text-sm text-slate-600 space-y-2">
                <p className="font-medium text-slate-900">No verification reports saved yet.</p>
                <p>
                  Sign in with Google and save a result from the Interactive Browser Inspection Lab above to publish or
                  archive your first verification record.
                </p>
              </div>
            ) : (
              <div className="space-y-3">
                {visibleReports.map((rep) => (
                  <div
                    key={rep.id}
                    className="border border-slate-200 rounded-xl p-4 bg-white space-y-2"
                  >
                    <div className="flex items-start justify-between gap-3">
                      <div className="min-w-0">
                        <p className="text-sm font-semibold text-slate-950 font-mono truncate">
                          {rep.sampleName}
                        </p>
                        <p className="text-xs text-slate-500">
                          {rep.verdict} · {rep.riskScore.toFixed(1)}% risk · {rep.platform} · {rep.authorLabel} ·{' '}
                          {rep.visibility}
                        </p>
                      </div>
                      {user && rep.authorId === user.uid && (
                        <button
                          type="button"
                          aria-label={`Delete report ${rep.sampleName}`}
                          onClick={() => void handleDeleteReport(rep.id)}
                          className="p-1.5 text-slate-500 hover:text-rose-700 rounded-md hover:bg-rose-50 transition-colors shrink-0"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      )}
                    </div>
                    <p className="text-sm text-slate-700">{rep.notes}</p>
                    <p className="text-[11px] font-mono text-slate-500 truncate tabular-nums">
                      SHA-256: {rep.sha256Prefix}
                    </p>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Enterprise / Custom Build Inquiry Form */}
          <div className="lg:col-span-6 space-y-6">
            <div className="border border-slate-200 rounded-xl p-6 bg-slate-50 space-y-5">
              <div className="space-y-1">
                <h3 className="text-lg font-semibold text-slate-950">
                  Request Custom Build or Security Audit
                </h3>
                <p className="text-sm text-slate-600">
                  Submit an air-gapped deployment or custom OS build request. Inquiry contact emails remain strictly
                  private to your account.
                </p>
              </div>

              <form onSubmit={(e) => void handleInquirySubmit(e)} noValidate className="space-y-4">
                <div>
                  <label
                    htmlFor="inq-org"
                    className="block text-xs font-semibold text-slate-700 mb-1"
                  >
                    Organization Name
                  </label>
                  <input
                    id="inq-org"
                    type="text"
                    maxLength={120}
                    value={organization}
                    onChange={(e) => setOrganization(e.target.value)}
                    placeholder="Northbridge Systems"
                    className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-lg text-slate-900"
                  />
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                  <div>
                    <label
                      htmlFor="inq-email"
                      className="block text-xs font-semibold text-slate-700 mb-1"
                    >
                      Contact Email
                    </label>
                    <input
                      id="inq-email"
                      type="email"
                      maxLength={120}
                      value={contactEmail}
                      onChange={(e) => setContactEmail(e.target.value)}
                      placeholder="security@company.example"
                      className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-lg text-slate-900"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="inq-platform"
                      className="block text-xs font-semibold text-slate-700 mb-1"
                    >
                      Target Platform
                    </label>
                    <select
                      id="inq-platform"
                      value={targetPlatform}
                      onChange={(e) => setTargetPlatform(e.target.value as InquiryPlatform)}
                      className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-lg text-slate-900"
                    >
                      {ALLOWED_INQUIRY_PLATFORMS.map((p) => (
                        <option key={p} value={p}>
                          {p}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>

                <div>
                  <label
                    htmlFor="inq-scope"
                    className="block text-xs font-semibold text-slate-700 mb-1"
                  >
                    Deployment Scope & Requirements
                  </label>
                  <textarea
                    id="inq-scope"
                    rows={3}
                    maxLength={1000}
                    value={scopeSummary}
                    onChange={(e) => setScopeSummary(e.target.value)}
                    placeholder="Describe target architectures, offline scan constraints, or custom quarantine audit needs."
                    className="w-full px-3 py-2 text-sm bg-white border border-slate-300 rounded-lg text-slate-900"
                  />
                </div>

                {inquiryFeedback && (
                  <p
                    role="status"
                    className={`text-xs font-medium ${
                      inquiryFeedback.type === 'success' ? 'text-emerald-700' : 'text-rose-700'
                    }`}
                  >
                    {inquiryFeedback.text}
                  </p>
                )}

                <button
                  type="submit"
                  disabled={inquiryBusy}
                  className="inline-flex items-center justify-center gap-2 w-full px-4 py-2.5 text-sm font-semibold text-white bg-blue-700 rounded-lg hover:bg-blue-800 disabled:opacity-50 transition-colors whitespace-nowrap"
                >
                  <Send className="w-4 h-4" />
                  <span>{inquiryBusy ? 'Submitting...' : 'Submit Security Inquiry'}</span>
                </button>
              </form>
            </div>

            {user && myInquiries.length > 0 && (
              <div className="border border-slate-200 rounded-xl p-5 space-y-3 bg-white">
                <h4 className="text-sm font-semibold text-slate-950">Your Submitted Inquiries</h4>
                <div className="space-y-2.5">
                  {myInquiries.map((inq) => (
                    <div
                      key={inq.id}
                      className="border border-slate-200 rounded-lg p-3 text-sm space-y-1"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-slate-900">{inq.organization}</span>
                        <span className="text-xs font-mono text-slate-500">
                          {inq.status} · {inq.targetPlatform}
                        </span>
                      </div>
                      <p className="text-xs text-slate-600">{inq.scopeSummary}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </section>
  );
};
