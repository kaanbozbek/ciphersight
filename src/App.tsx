import { useState, type ReactNode } from 'react';
import {
  Activity,
  AlertCircle,
  ArrowDownRight,
  ArrowRight,
  ArrowUpRight,
  Bell,
  Boxes,
  CalendarClock,
  CheckCircle2,
  ChevronDown,
  CircleHelp,
  Clock3,
  Code2,
  Command,
  Download,
  FileBarChart,
  FileCheck2,
  Filter,
  GitBranch,
  GitCommitHorizontal,
  GitPullRequest,
  Gauge,
  HardDrive,
  History,
  LayoutDashboard,
  ListFilter,
  Menu,
  MoreHorizontal,
  PanelLeftClose,
  PackageCheck,
  Plus,
  RefreshCw,
  Search,
  Settings2,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  TriangleAlert,
  UserRound,
  Waypoints,
  X,
  Zap,
} from 'lucide-react';
import type { LucideIcon } from 'lucide-react';

type PageKey =
  | 'Overview'
  | 'Repositories'
  | 'Findings'
  | 'Crypto Inventory'
  | 'Git Timeline'
  | 'Migration Planner'
  | 'Risk Matrix'
  | 'Policies'
  | 'Reports'
  | 'Settings';

type NavItem = { label: PageKey; icon: LucideIcon; badge?: string };
type NavGroup = { label: string; items: NavItem[] };

const navGroups: NavGroup[] = [
  {
    label: 'Workspace',
    items: [
      { label: 'Overview', icon: LayoutDashboard },
      { label: 'Repositories', icon: HardDrive },
      { label: 'Findings', icon: ShieldAlert, badge: '5' },
      { label: 'Crypto Inventory', icon: Boxes },
    ],
  },
  {
    label: 'Investigate',
    items: [
      { label: 'Git Timeline', icon: History },
      { label: 'Migration Planner', icon: Waypoints, badge: '3' },
      { label: 'Risk Matrix', icon: Gauge },
    ],
  },
  {
    label: 'Govern',
    items: [
      { label: 'Policies', icon: FileCheck2 },
      { label: 'Reports', icon: FileBarChart },
      { label: 'Settings', icon: Settings2 },
    ],
  },
];

const findings = [
  { severity: 'Critical', title: 'RSA key exchange below approved baseline', algorithm: 'RSA-1024', location: 'src/main/java/com/example/CryptoService.java:12', rule: 'CL-JAVA-SIG-001', pQC: 'Vulnerable', confidence: 'High', owner: 'Platform security', age: '2h ago' },
  { severity: 'High', title: 'Legacy DSA signing still in production path', algorithm: 'DSA-1024', location: 'src/main/java/com/example/CryptoService.java:28', rule: 'CL-JAVA-KPG-001', pQC: 'Vulnerable', confidence: 'High', owner: 'Payments API', age: '2h ago' },
  { severity: 'High', title: 'AES uses ECB mode for payload encryption', algorithm: 'AES / ECB', location: 'src/main/java/com/example/CryptoService.java:21', rule: 'CL-JAVA-CIPHER-001', pQC: 'Resistant candidate', confidence: 'Medium', owner: 'Payments API', age: '2h ago' },
  { severity: 'High', title: 'DH parameter size is below policy minimum', algorithm: 'DH-512', location: 'src/main/java/com/example/CryptoService.java:42', rule: 'CL-JAVA-KPG-001', pQC: 'Vulnerable', confidence: 'Medium', owner: 'Platform security', age: '2h ago' },
  { severity: 'Medium', title: 'Non-cryptographic PRNG used in token helper', algorithm: 'Non-cryptographic PRNG', location: 'src/main/java/com/example/CryptoService.java:35', rule: 'CL-RNG-001', pQC: 'Not applicable', confidence: 'High', owner: 'Identity team', age: '2h ago' },
];

const repositories = [
  { name: 'services-java', path: '/repos/services-java', language: 'Java', branch: 'HEAD', scanned: '12 min ago', findings: 5, high: 4, coverage: '3/3', status: 'Healthy', accent: 'blue' },
  { name: 'webapp-python', path: '/repos/webapp-python', language: 'Python', branch: 'HEAD', scanned: '1h ago', findings: 4, high: 4, coverage: '3/3', status: 'Needs review', accent: 'amber' },
  { name: 'edge-gateway', path: '/repos/edge-gateway', language: 'Go', branch: 'main', scanned: 'Yesterday', findings: 0, high: 0, coverage: '8/8', status: 'Healthy', accent: 'teal' },
];

const inventoryGroups = [
  { name: 'Signature', count: 2, items: [['RSA', 'SHA-1', 'signature', '1024', 'Vulnerable', 'High'], ['DSA', '—', 'key generation', '1024', 'Vulnerable', 'High']] },
  { name: 'Block cipher', count: 1, items: [['AES', 'ECB', 'encryption', '—', 'Resistant candidate', 'High']] },
  { name: 'Key agreement', count: 1, items: [['DH', '—', 'key generation', '512', 'Vulnerable', 'High']] },
  { name: 'Other', count: 1, items: [['Non-cryptographic PRNG', '—', 'random', '—', 'Not applicable', 'Medium']] },
];

function App() {
  const [activePage, setActivePage] = useState<PageKey>('Overview');
  const [isSidebarOpen, setIsSidebarOpen] = useState(false);
  const [showCommand, setShowCommand] = useState(false);
  const [repo, setRepo] = useState('services-java');
  const [scanRunning, setScanRunning] = useState(false);
  const [notice, setNotice] = useState('');

  const handleScan = () => {
    setScanRunning(true);
    setNotice('Scan queued for services-java');
    window.setTimeout(() => setScanRunning(false), 1600);
  };

  const navigate = (page: PageKey) => {
    setActivePage(page);
    setIsSidebarOpen(false);
  };

  return (
    <div className="app-shell">
      <aside className={`sidebar ${isSidebarOpen ? 'sidebar-open' : ''}`}>
        <div className="brand-row">
          <div className="brand-mark"><ShieldCheck size={18} strokeWidth={2.4} /></div>
          <div>
            <div className="brand-name">CipherSight</div>
            <div className="brand-subtitle">Cryptographic discovery &amp; PQC readiness</div>
          </div>
          <button className="icon-button sidebar-close" onClick={() => setIsSidebarOpen(false)} aria-label="Close navigation"><PanelLeftClose size={17} /></button>
        </div>

        <div className="workspace-switcher">
          <div className="workspace-avatar">CS</div>
          <div className="workspace-copy"><span>Security workspace</span><strong>Acme platform</strong></div>
          <ChevronDown size={15} />
        </div>

        <nav className="main-nav" aria-label="Main navigation">
          {navGroups.map((group) => (
            <div className="nav-group" key={group.label}>
              <div className="nav-label">{group.label}</div>
              {group.items.map((item) => {
                const Icon = item.icon;
                return (
                  <button key={item.label} className={`nav-item ${activePage === item.label ? 'active' : ''}`} onClick={() => navigate(item.label)}>
                    <Icon size={17} strokeWidth={1.9} />
                    <span>{item.label}</span>
                    {item.badge && <span className="nav-badge">{item.badge}</span>}
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <div className="system-status"><span className="status-dot" />Scanner online</div>
          <div className="version-label">v0.1.0-dev · rules 2026.12.1</div>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div className="topbar-left">
            <button className="icon-button mobile-menu" onClick={() => setIsSidebarOpen(true)} aria-label="Open navigation"><Menu size={19} /></button>
            <div className="breadcrumb"><span>CipherSight</span><span className="breadcrumb-slash">/</span><strong>{activePage}</strong></div>
          </div>
          <div className="topbar-actions">
            <div className="topbar-select"><GitBranch size={14} /><select value={repo} onChange={(event) => setRepo(event.target.value)} aria-label="Select repository"><option>services-java</option><option>webapp-python</option><option>edge-gateway</option></select><ChevronDown size={14} /></div>
            <span className="sync-label"><span className="status-dot" />Synced 12 min ago</span>
            <button className="icon-button" aria-label="Notifications"><Bell size={17} /><span className="notification-dot" /></button>
            <button className="avatar-button" aria-label="Account menu"><UserRound size={16} /></button>
          </div>
        </header>

        {notice && <div className="toast"><CheckCircle2 size={16} />{notice}<button onClick={() => setNotice('')} aria-label="Dismiss notification"><X size={14} /></button></div>}
        {showCommand && <CommandPalette onClose={() => setShowCommand(false)} onNavigate={navigate} />}

        <div className="page-wrap">
          {activePage === 'Overview' && <Overview onNavigate={navigate} onScan={handleScan} scanRunning={scanRunning} onOpenCommand={() => setShowCommand(true)} />}
          {activePage === 'Repositories' && <Repositories onScan={handleScan} scanRunning={scanRunning} />}
          {activePage === 'Findings' && <Findings />}
          {activePage === 'Crypto Inventory' && <CryptoInventory />}
          {activePage === 'Git Timeline' && <GitTimeline />}
          {activePage === 'Migration Planner' && <MigrationPlanner />}
          {activePage === 'Risk Matrix' && <RiskMatrix />}
          {activePage === 'Policies' && <Policies />}
          {activePage === 'Reports' && <Reports />}
          {activePage === 'Settings' && <Settings />}
        </div>
      </main>
    </div>
  );
}

function PageHeader({ eyebrow, title, description, actions }: { eyebrow?: string; title: string; description: string; actions?: ReactNode }) {
  return (
    <div className="page-header">
      <div><div className="eyebrow">{eyebrow || 'Workspace'}</div><h1>{title}</h1><p>{description}</p></div>
      {actions && <div className="page-actions">{actions}</div>}
    </div>
  );
}

function Button({ children, variant = 'primary', icon: Icon, onClick }: { children: ReactNode; variant?: 'primary' | 'secondary' | 'ghost'; icon?: LucideIcon; onClick?: () => void }) {
  return <button className={`button button-${variant}`} onClick={onClick}>{Icon && <Icon size={15} />}{children}</button>;
}

function MetricCard({ label, value, helper, tone = 'default', icon: Icon, trend }: { label: string; value: string; helper: string; tone?: 'default' | 'danger' | 'warning' | 'success' | 'accent'; icon?: LucideIcon; trend?: 'up' | 'down' }) {
  return <div className={`metric-card tone-${tone}`}><div className="metric-top"><span>{label}</span>{Icon && <div className="metric-icon"><Icon size={16} /></div>}</div><div className="metric-value">{value}</div><div className="metric-helper">{trend === 'up' && <ArrowUpRight size={13} />}{trend === 'down' && <ArrowDownRight size={13} />}{helper}</div></div>;
}

function Overview({ onNavigate, onScan, scanRunning, onOpenCommand }: { onNavigate: (page: PageKey) => void; onScan: () => void; scanRunning: boolean; onOpenCommand: () => void }) {
  return <>
    <PageHeader eyebrow="Security posture" title="Good morning, Alex" description="Here is what needs your attention across the cryptographic estate." actions={<><Button variant="secondary" icon={Command} onClick={onOpenCommand}>Quick actions</Button><Button icon={RefreshCw} onClick={onScan}>{scanRunning ? 'Scanning…' : 'Run scan'}</Button></>} />
    <div className="posture-banner"><div className="posture-icon"><ShieldCheck size={20} /></div><div className="posture-copy"><strong>Action required</strong><span>5 active findings are blocking your quantum-readiness target. Prioritize the 3 vulnerable algorithms in services-java.</span></div><Button variant="ghost" icon={ArrowRight} onClick={() => onNavigate('Findings')}>Review findings</Button></div>
    <div className="metric-grid"><MetricCard label="Repositories scanned" value="2 / 3" helper="1 repository awaiting scan" icon={HardDrive} tone="accent" /><MetricCard label="Active findings" value="5" helper="2 new since last scan" trend="up" icon={ShieldAlert} tone="danger" /><MetricCard label="Critical & high" value="4" helper="Across 2 repositories" icon={TriangleAlert} tone="warning" /><MetricCard label="PQC readiness" value="42%" helper="3 vulnerable · 1 candidate" trend="up" icon={Zap} tone="accent" /></div>
    <div className="section-grid overview-grid">
      <SectionCard title="Priority queue" subtitle="The shortest path to lower risk" action={<button className="text-button" onClick={() => onNavigate('Findings')}>View all <ArrowRight size={14} /></button>}><div className="priority-list"><PriorityRow rank="01" title="Replace RSA-1024 signing" meta="services-java · CryptoService.java:12" badge="Critical" /><PriorityRow rank="02" title="Move AES from ECB to GCM" meta="services-java · CryptoService.java:21" badge="High" /><PriorityRow rank="03" title="Upgrade DH parameters" meta="services-java · CryptoService.java:42" badge="High" /></div></SectionCard>
      <SectionCard title="Posture trend" subtitle="Open risk over the last 30 days" action={<span className="trend-positive"><ArrowDownRight size={14} /> 18% lower</span>}><div className="chart-wrap"><TrendChart /><div className="chart-labels"><span>Nov 08</span><span>Nov 22</span><span>Dec 07</span></div></div></SectionCard>
    </div>
    <div className="section-grid overview-grid bottom-grid">
      <SectionCard title="Coverage by repository" subtitle="Detection coverage and latest scan"><div className="coverage-list"><CoverageRow name="services-java" detail="Java · 3 files" value="100%" status="4 high" /><CoverageRow name="webapp-python" detail="Python · 3 files" value="100%" status="4 high" /><CoverageRow name="edge-gateway" detail="Go · not scanned" value="—" status="Queued" /></div></SectionCard>
      <SectionCard title="Recent activity" subtitle="The last changes in your workspace"><div className="activity-list"><ActivityRow icon={Activity} title="Scan completed" detail="services-java · 5 findings detected" time="12 min ago" /><ActivityRow icon={GitCommitHorizontal} title="New commit indexed" detail="9bbdcb1 · Initial commit" time="18 min ago" /><ActivityRow icon={FileCheck2} title="Policy check failed" detail="Production cryptography baseline" time="18 min ago" /></div></SectionCard>
    </div>
  </>;
}

function PriorityRow({ rank, title, meta, badge }: { rank: string; title: string; meta: string; badge: string }) { return <div className="priority-row"><span className="rank">{rank}</span><div className="row-main"><strong>{title}</strong><span>{meta}</span></div><SeverityBadge severity={badge} /></div>; }
function CoverageRow({ name, detail, value, status }: { name: string; detail: string; value: string; status: string }) { return <div className="coverage-row"><div className="repo-symbol"><Code2 size={15} /></div><div className="row-main"><strong>{name}</strong><span>{detail}</span></div><div className="coverage-progress"><div className="progress-track"><div className={`progress-fill ${value === '—' ? 'muted' : ''}`} style={{ width: value === '—' ? '0%' : value }} /></div><span>{value}</span></div><span className={`status-pill ${status === 'Queued' ? 'pill-muted' : 'pill-danger'}`}>{status}</span></div>; }
function ActivityRow({ icon: Icon, title, detail, time }: { icon: LucideIcon; title: string; detail: string; time: string }) { return <div className="activity-row"><div className="activity-icon"><Icon size={15} /></div><div className="row-main"><strong>{title}</strong><span>{detail}</span></div><time>{time}</time></div>; }

function SectionCard({ title, subtitle, action, children }: { title: string; subtitle?: string; action?: ReactNode; children: ReactNode }) { return <section className="section-card"><div className="section-heading"><div><h2>{title}</h2>{subtitle && <p>{subtitle}</p>}</div>{action}</div>{children}</section>; }

function SeverityBadge({ severity }: { severity: string }) { const tone = severity.toLowerCase().replace(' ', '-'); return <span className={`severity-badge ${tone}`}><span />{severity}</span>; }
function PQCBadge({ value }: { value: string }) { const tone = value === 'Vulnerable' ? 'pqc-danger' : value === 'Resistant candidate' ? 'pqc-success' : 'pqc-muted'; return <span className={`pqc-badge ${tone}`}>{value}</span>; }
function TrendChart() { return <div className="trend-chart"><svg viewBox="0 0 620 160" role="img" aria-label="Posture trend declining"><defs><linearGradient id="trend-fill" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stopColor="#2f6fed" stopOpacity=".18" /><stop offset="100%" stopColor="#2f6fed" stopOpacity="0" /></linearGradient></defs><path d="M0 38 C55 40, 75 52, 120 48 S205 62, 250 72 S330 67, 380 88 S465 94, 520 112 S580 104, 620 124 L620 160 L0 160 Z" fill="url(#trend-fill)" /><path d="M0 38 C55 40, 75 52, 120 48 S205 62, 250 72 S330 67, 380 88 S465 94, 520 112 S580 104, 620 124" fill="none" stroke="#2f6fed" strokeWidth="3" strokeLinecap="round" /><circle cx="620" cy="124" r="5" fill="#fff" stroke="#2f6fed" strokeWidth="3" /></svg></div>; }
function Repositories({ onScan, scanRunning }: { onScan: () => void; scanRunning: boolean }) { return <>
  <PageHeader eyebrow="Workspace / repositories" title="Repositories" description="Keep detection coverage healthy across every codebase in scope." actions={<Button icon={Plus}>Add repository</Button>} />
  <div className="toolbar"><div className="search-input"><Search size={16} /><input placeholder="Search repositories" /></div><div className="toolbar-right"><span className="muted-text">3 repositories</span><Button variant="secondary" icon={RefreshCw} onClick={onScan}>{scanRunning ? 'Scanning…' : 'Scan selected'}</Button></div></div>
  <div className="repo-grid">{repositories.map((repository) => <RepositoryCard key={repository.name} repository={repository} onScan={onScan} />)}</div>
  <SectionCard title="Scan history" subtitle="Recent scans across the workspace"><div className="scan-table"><ScanRow repo="services-java" branch="HEAD · 9bbdcb1" status="Completed" findings="5 active" time="12 min ago" duration="00:00:42" /><ScanRow repo="webapp-python" branch="HEAD · a84fc12" status="Completed" findings="4 active" time="1h ago" duration="00:01:08" /><ScanRow repo="edge-gateway" branch="main · —" status="Queued" findings="Awaiting scan" time="Not started" duration="—" /></div></SectionCard>
</>; }
function RepositoryCard({ repository, onScan }: { repository: typeof repositories[number]; onScan: () => void }) { return <div className={`repository-card accent-${repository.accent}`}><div className="repo-card-top"><div className="repo-card-title"><div className="repo-icon"><Code2 size={17} /></div><div><h3>{repository.name}</h3><span>{repository.path}</span></div></div><button className="icon-button" aria-label={`More actions for ${repository.name}`}><MoreHorizontal size={17} /></button></div><div className="repo-card-meta"><span><GitBranch size={14} />{repository.branch}</span><span><Clock3 size={14} />{repository.scanned}</span></div><div className="repo-card-stats"><div><span>Active</span><strong>{repository.findings}</strong></div><div><span>High / critical</span><strong className={repository.high > 0 ? 'text-danger' : ''}>{repository.high}</strong></div><div><span>Coverage</span><strong>{repository.coverage}</strong></div></div><div className="repo-card-footer"><span className={`status-pill ${repository.status === 'Healthy' ? 'pill-success' : 'pill-warning'}`}><span className="status-dot" />{repository.status}</span><Button variant="secondary" icon={RefreshCw} onClick={onScan}>New scan</Button></div></div>; }
function ScanRow({ repo, branch, status, findings: findingCount, time, duration }: { repo: string; branch: string; status: string; findings: string; time: string; duration: string }) { return <div className="scan-row"><div className="scan-repo"><div className="repo-icon small"><Code2 size={14} /></div><div><strong>{repo}</strong><span>{branch}</span></div></div><span className={`status-pill ${status === 'Completed' ? 'pill-success' : 'pill-warning'}`}>{status}</span><span>{findingCount}</span><span>{time}</span><span>{duration}</span><button className="icon-button"><MoreHorizontal size={16} /></button></div>; }

function Findings() { const [focus, setFocus] = useState('Open'); const [query, setQuery] = useState(''); const [showFilters, setShowFilters] = useState(false); return <>
  <PageHeader eyebrow="Workspace / findings" title="Findings" description="Triage the issues that create the most exposure, without losing the context behind each detection." actions={<><Button variant="secondary" icon={Download}>Export</Button><Button icon={ListFilter}>Create view</Button></>} />
  <div className="insight-banner"><div className="insight-icon"><Sparkles size={17} /></div><div><strong>Recommended focus</strong><span>Resolve the 3 vulnerable algorithms first. They account for 80% of your current quantum exposure.</span></div><button className="text-button">Apply focus <ArrowRight size={14} /></button></div>
  <div className="filter-bar"><div className="focus-tabs">{['Open', 'All', 'Resolved'].map((option) => <button key={option} className={focus === option ? 'active' : ''} onClick={() => setFocus(option)}>{option}<span>{option === 'Resolved' ? '0' : option === 'All' ? '5' : '5'}</span></button>)}</div><div className="filter-actions"><div className="search-input compact"><Search size={15} /><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search findings" /></div><button className={`filter-toggle ${showFilters ? 'active' : ''}`} onClick={() => setShowFilters((value) => !value)}><Filter size={15} />Filters{showFilters && <span>2</span>}</button></div></div>
  {showFilters && <div className="filter-panel"><div><label>Severity</label><div className="chip-row"><button className="chip selected">High &amp; critical</button><button className="chip">Medium</button><button className="chip">Low</button></div></div><div><label>Repository</label><select><option>All repositories</option><option>services-java</option><option>webapp-python</option></select></div><div><label>Confidence</label><select><option>Any confidence</option><option>High</option><option>Medium</option></select></div><button className="text-button clear-filter">Clear all</button></div>}
  <div className="findings-summary"><span><strong>{query ? '2' : '5'}</strong> findings in scope</span><span className="legend"><span className="legend-item"><i className="legend-dot danger" />Needs action</span><span className="legend-item"><i className="legend-dot neutral" />Not applicable</span></span></div>
  <div className="table-card"><div className="data-table findings-table"><div className="table-head"><span>Finding</span><span>Repository</span><span>Signal</span><span>PQC status</span><span>Owner</span><span>First seen</span><span /></div>{findings.filter((item) => item.title.toLowerCase().includes(query.toLowerCase()) || item.algorithm.toLowerCase().includes(query.toLowerCase())).map((finding) => <div className="table-row" key={finding.title}><div className="finding-title"><SeverityBadge severity={finding.severity} /><strong>{finding.title}</strong><span>{finding.location}</span></div><div className="table-cell-stack"><strong>services-java</strong><span>{finding.algorithm}</span></div><div className="table-cell-stack"><strong>{finding.confidence}</strong><span>{finding.rule}</span></div><div><PQCBadge value={finding.pQC} /></div><div className="table-cell-stack"><strong>{finding.owner}</strong><span>Assigned</span></div><div className="table-cell-stack"><strong>Dec 07, 2026</strong><span>{finding.age}</span></div><button className="icon-button"><ArrowRight size={16} /></button></div>)}</div><div className="table-footer"><span>Showing {query ? '2' : '5'} of 5 findings</span><div><button className="pagination-button">Previous</button><button className="pagination-button active">1</button><button className="pagination-button">Next</button></div></div></div>
</>; }

function CryptoInventory() { return <>
  <PageHeader eyebrow="Workspace / inventory" title="Crypto inventory" description="A complete, explainable map of cryptographic assets in use. Inventory is context, not risk by itself." actions={<><Button variant="secondary" icon={Download}>Export inventory</Button><Button icon={SlidersHorizontal}>Group: primitive</Button></>} />
  <div className="metric-grid four"><MetricCard label="Distinct assets" value="5" helper="Across 2 repositories" icon={Boxes} tone="accent" /><MetricCard label="Occurrences" value="5" helper="1 asset per finding" icon={Activity} /><MetricCard label="Unknown algorithm" value="0" helper="All assets classified" icon={CircleHelp} tone="success" /><MetricCard label="Unknown key size" value="1" helper="RSA runtime size" icon={AlertCircle} tone="warning" /></div>
  <div className="info-callout"><AlertCircle size={17} /><span>Unknown values stay visible for review. They never silently become “safe”.</span><button className="text-button">Review unknowns <ArrowRight size={14} /></button></div>
  <div className="inventory-groups">{inventoryGroups.map((group) => <InventoryGroup key={group.name} group={group} />)}</div>
</>; }
function InventoryGroup({ group }: { group: typeof inventoryGroups[number] }) { return <div className="table-card inventory-group"><div className="group-title"><div><h2>{group.name}</h2><span>{group.count} occurrence{group.count === 1 ? '' : 's'}</span></div><button className="icon-button"><MoreHorizontal size={17} /></button></div><div className="data-table inventory-table"><div className="table-head"><span>Algorithm</span><span>Parameter</span><span>Operation</span><span>Key size</span><span>Repository</span><span>PQC</span><span>Worst severity</span><span /></div>{group.items.map((item) => <div className="table-row" key={item[0]}><div className="table-cell-stack"><strong>{item[0]}</strong><span>{group.name.toLowerCase()}</span></div><span>{item[1]}</span><span>{item[2]}</span><span className={item[3] === 'unknown' ? 'text-accent' : ''}>{item[3]}</span><span>services-java <small>(1)</small></span><PQCBadge value={item[4]} /><SeverityBadge severity={item[5]} /><button className="text-button">View findings <ArrowRight size={13} /></button></div>)}</div></div>; }

function GitTimeline() { return <>
  <PageHeader eyebrow="Investigate / source history" title="Git timeline" description="Understand when cryptographic risk entered the codebase and what changed around it." actions={<Button variant="secondary" icon={Download}>Export timeline</Button>} />
  <div className="coverage-banner"><div className="coverage-banner-icon"><History size={17} /></div><div><strong>History coverage: 1 of 1 commit scanned</strong><span>First-parent history is complete to the repository root. Merged branch changes are attributed to the merge commit.</span></div><span className="status-pill pill-success">Complete</span></div>
  <div className="timeline-toolbar"><div><label>Event type</label><select><option>All events</option><option>Findings introduced</option><option>Findings resolved</option></select></div><span className="muted-text">5 events in range</span><div className="timeline-range"><CalendarClock size={15} />Dec 07, 2026 <ChevronDown size={14} /></div></div>
  <SectionCard title="services-java history" subtitle="Cryptographic drift and findings by commit"><div className="timeline"><TimelineCommit hash="9bbdcb1" date="Dec 07, 2026 · 10:58 AM" message="Initial commit" items={[['DH-512', 'high', 'src/main/java/com/example/CryptoService.java:42', 'CL-JAVA-KPG-001'], ['Non-cryptographic PRNG', 'medium', 'src/main/java/com/example/CryptoService.java:35', 'CL-RNG-001'], ['DSA', 'high', 'src/main/java/com/example/CryptoService.java:28', 'CL-JAVA-KPG-001'], ['AES / ECB', 'high', 'src/main/java/com/example/CryptoService.java:21', 'CL-JAVA-CIPHER-001'], ['RSA / SHA-1', 'critical', 'src/main/java/com/example/CryptoService.java:12', 'CL-JAVA-SIG-001']]} /></div></SectionCard>
  <SectionCard title="Compare references" subtitle="Use a base and head ref to isolate risk introduced between releases"><div className="compare-form"><div><label>Base ref</label><div className="input-with-icon"><GitBranch size={14} /><input defaultValue="HEAD~1" /></div></div><div><label>Head ref</label><div className="input-with-icon"><GitBranch size={14} /><input defaultValue="HEAD" /></div></div><Button icon={GitPullRequest}>Compare</Button></div></SectionCard>
</>; }
function TimelineCommit({ hash, date, message, items }: { hash: string; date: string; message: string; items: string[][] }) { return <div className="timeline-commit"><div className="timeline-marker"><span /></div><div className="commit-card"><div className="commit-header"><div><code>{hash}</code><span>{date}</span><strong>{message}</strong></div><span className="commit-branch"><GitBranch size={13} /> Dev</span></div><div className="commit-events">{items.map((item) => <div className="commit-event" key={item[0]}><span className="event-label">introduced</span><SeverityBadge severity={item[1]} /><strong>{item[0]}</strong><code>{item[2]}</code><span className="rule-code">{item[3]}</span></div>)}</div></div></div>; }

type MigrationItemData = { title: string; primitive: string; repository: string; severity: string; description: string; verification: string; owner: string; status: string };

const migrationItems: MigrationItemData[] = [
  { title: 'AES · encryption', primitive: 'AES / ECB', repository: 'services-java', severity: 'High', description: 'Replace ECB with an AEAD mode (AES-GCM / AES-GCM-SIV).', verification: 'Verify ciphertext compatibility and replay protection.', owner: 'Payments API', status: 'Planned' },
  { title: 'RSA · signature', primitive: 'RSA-1024 / SHA-1', repository: 'services-java', severity: 'Critical', description: 'Move signing to RSA-3072 or an approved elliptic-curve signature.', verification: 'Verify vendor, HSM, protocol, and key rotation support.', owner: 'Platform security', status: 'Planned' },
  { title: 'DH · key generation', primitive: 'DH-512', repository: 'services-java', severity: 'High', description: 'Upgrade parameters to the approved 2048-bit minimum.', verification: 'Verify peer compatibility before enabling the new group.', owner: 'Platform security', status: 'Planned' },
];

function MigrationPlanner() {
  const [expandedItem, setExpandedItem] = useState('AES · encryption');
  const [savedItems, setSavedItems] = useState<string[]>([]);
  return <>
    <PageHeader eyebrow="Investigate / remediation" title="Migration planner" description="Backlog by repository and operation. Classical remediation and PQC migration are separate tracks." actions={<Button icon={Plus}>Add item</Button>} />
    <div className="migration-summary-grid"><SectionCard title="Remediation progress"><div className="progress-summary"><ProgressSummaryRow label="Classical remediation" value="0/5 done (0%)" /><ProgressSummaryRow label="PQC migration" value="0/0 done (0%)" /><div className="summary-stat-grid"><SummaryStat value="5" label="Total items" /><SummaryStat value="5" label="Active findings" /><SummaryStat value="0" label="Verified done" /></div></div></SectionCard><SectionCard title="Status breakdown"><div className="status-breakdown"><StatusBreakdown title="Classical (5)" planned="5" inProgress="0" done="0" verified="0" /><StatusBreakdown title="PQC (0)" planned="0" inProgress="0" done="0" verified="0" /></div></SectionCard></div>
    <div className="planner-note"><AlertCircle size={16} /><span>Marking an item done never resolves findings — only a rescan that no longer detects them does. No migration date is implied before vendor, HSM, library and protocol support have been verified.</span></div>
    <div className="migration-tracks"><section><div className="track-heading"><div><h2>Classical remediation <span>(5)</span></h2><p>Weak today, independent of quantum computing.</p></div><span className="track-label">SERVICES-JAVA · ENCRYPTION</span></div><div className="migration-items">{migrationItems.map((item) => <MigrationItem key={item.title} item={item} expanded={expandedItem === item.title} saved={savedItems.includes(item.title)} onToggle={() => setExpandedItem(expandedItem === item.title ? '' : item.title)} onSave={() => setSavedItems([...savedItems, item.title])} />)}</div></section><section><div className="track-heading"><div><h2>PQC migration <span>(0)</span></h2><p>Quantum-vulnerable key establishment and signatures; plan by usage.</p></div><span className="track-label">NO ITEMS YET</span></div><div className="empty-track"><PackageCheck size={22} /><strong>No PQC migration items</strong><span>Items will appear here when quantum-vulnerable usage is classified.</span><button className="text-button">Learn about PQC scope <ArrowRight size={14} /></button></div></section></div>
  </>;
}
function ProgressSummaryRow({ label, value }: { label: string; value: string }) { return <div className="progress-summary-row"><div><strong>{label}</strong><span>{value}</span></div><div className="progress-track"><div className="progress-fill" style={{ width: '0%' }} /></div></div>; }
function SummaryStat({ value, label }: { value: string; label: string }) { return <div className="summary-stat"><strong>{value}</strong><span>{label}</span></div>; }
function StatusBreakdown({ title, planned, inProgress, done, verified }: { title: string; planned: string; inProgress: string; done: string; verified: string }) { return <div className="status-breakdown-column"><strong>{title}</strong><StatusBar label="Planned" value={planned} tone="planned" /><StatusBar label="In progress" value={inProgress} tone="progress" /><StatusBar label="Done" value={done} tone="done" /><StatusBar label="Verified" value={verified} tone="verified" /></div>; }
function StatusBar({ label, value, tone }: { label: string; value: string; tone: string }) { return <div className={`status-breakdown-row ${tone}`}><span>{label}</span><strong>{value}</strong></div>; }
function MigrationItem({ item, expanded, saved, onToggle, onSave }: { item: MigrationItemData; expanded: boolean; saved: boolean; onToggle: () => void; onSave: () => void }) { return <div className={`migration-item ${expanded ? 'expanded' : ''}`}><div className="migration-item-header"><button className="migration-item-toggle" onClick={onToggle}><div><strong>{item.title}</strong><span>{item.repository} · {item.primitive}</span></div><span className="migration-chevron">{expanded ? '−' : '+'}</span></button><SeverityBadge severity={item.severity} /><span className="migration-state">{saved ? 'Saved' : '1 active'} <ArrowRight size={13} /></span></div>{expanded && <div className="migration-item-body"><p className="migration-description">{item.description}</p><span className="verification-note">Verification: {item.verification}</span><div className="migration-form"><div><label>Status</label><select defaultValue={item.status}><option>Planned</option><option>In progress</option><option>Done</option><option>Verified</option></select></div><div className="owner-field"><label>Owner</label><input defaultValue={item.owner} /></div><div className="notes-field"><label>Notes</label><textarea placeholder="Add implementation notes or validation evidence" /></div><Button variant="secondary" onClick={onSave}>{saved ? 'Saved' : 'Save item'}</Button></div></div>}</div>; }

const riskRepositories = [{ name: 'services-java', score: '31', level: 'Critical', critical: '0', high: '4', pqc: '3', active: '5', scan: '1h ago' }, { name: 'webapp-python', score: '26', level: 'High', critical: '0', high: '4', pqc: '1', active: '4', scan: '1h ago' }];
function RiskMatrix() { return <>
  <PageHeader eyebrow="Investigate / exposure" title="Risk matrix" description="All repositories ranked by composite risk score (Critical×10 + High×5 + PQC-vulnerable×2 + active)." actions={<Button variant="secondary" icon={Download}>Export matrix</Button>} />
  <div className="metric-grid risk-metrics"><MetricCard label="Total repos" value="2" helper="In scope" icon={HardDrive} /><MetricCard label="Critical risk" value="1" helper="Needs immediate action" icon={ShieldAlert} tone="danger" /><MetricCard label="High risk" value="1" helper="Needs remediation plan" icon={TriangleAlert} tone="warning" /><MetricCard label="Clean" value="0" helper="No repositories yet" icon={CheckCircle2} tone="success" /></div>
  <div className="risk-method"><Gauge size={16} /><span>Risk scores combine finding severity, active exposure, and PQC vulnerability so teams can compare repositories using one consistent signal.</span><button className="text-button">How scoring works <ArrowRight size={14} /></button></div>
  <div className="table-card risk-repo-table"><div className="data-table"><div className="table-head"><span>Repository</span><span>Risk score</span><span>Critical</span><span>High</span><span>PQC vuln</span><span>Active</span><span>Last scan</span><span>Actions</span></div>{riskRepositories.map((repository) => <div className="table-row" key={repository.name}><strong className="risk-repo-name">{repository.name}</strong><div className="risk-score-cell"><strong>{repository.score}</strong><SeverityBadge severity={repository.level} /><div className="risk-score-bar"><span style={{ width: `${Number(repository.score) * 2.3}%` }} /></div></div><RiskCount value={repository.critical} /><RiskCount value={repository.high} tone="orange" /><RiskCount value={repository.pqc} tone="purple" /><strong>{repository.active}</strong><span>{repository.scan}</span><div className="risk-actions"><button className="text-button">Findings <ArrowRight size={12} /></button><button className="text-button">Migration <ArrowRight size={12} /></button></div></div>)}</div></div>
</>; }
function RiskCount({ value, tone = 'neutral' }: { value: string; tone?: string }) { return <div className="risk-count"><strong>{value}</strong><span className={`count-bar ${tone}`}><i style={{ width: `${Math.max(Number(value) * 22, 8)}px` }} /></span></div>; }

function Policies() { return <>
  <PageHeader eyebrow="Govern / controls" title="Policies" description="Organisational policies decide what fails at gate. They are separate from the official standards cited by rules." actions={<Button variant="secondary" icon={RefreshCw}>Re-evaluate</Button>} />
  <div className="policy-notice"><AlertCircle size={16} /><span>Built-in policies are opinionated defaults. Custom policies are loaded from YAML files.</span><button className="text-button">Policy documentation <ArrowRight size={14} /></button></div>
  <div className="policy-config-list"><PolicyConfigCard title="CryptoLens default" badges={['builtin', 'default v1', 'default.yaml']} description="Fails on high/critical classical findings, legacy TLS, certificate-validation bypasses and committed private keys. PQC exposure is reported, not gated." constraints={[['fail on severity', 'high'], ['min rsa bits', '2048'], ['min tls version', '1.2'], ['forbidden algorithms', 'DES, 3DES, RC4, RC2, MD4'], ['forbidden in security context', 'MD5, SHA-1'], ['forbid cert validation bypass', 'true'], ['forbid private keys', 'true'], ['pqc vulnerable', 'report'], ['ignore scopes', 'test, docs, example'], ['gate new only', 'true']]} note="PQC-vulnerable algorithms are reported for migration planning but do not fail the gate." exceptions="No exceptions." /><PolicyConfigCard title="Example org policy — CNSA-style strict (synthetic example)" badges={['builtin', 'org-pqc-strict v1', 'org-pqc-strict.yaml']} description="Example of a stricter organisational policy — RSA >= 3072, P-384 only, TLS 1.2 minimum, ML-KEM-768+ and fail on medium." constraints={[['fail on severity', 'medium'], ['min rsa bits', '3072'], ['min tls version', '1.2'], ['required ec curves', 'P-384'], ['pqc baseline', 'ML-KEM-768+'], ['forbid legacy algorithms', 'true']]} note="Use this example as a starting point for a production policy after security review." exceptions="No exceptions." /></div>
</>; }
function PolicyConfigCard({ title, badges, description, constraints, note, exceptions }: { title: string; badges: string[]; description: string; constraints: string[][]; note: string; exceptions: string }) { return <div className="policy-config-card"><div className="policy-config-header"><div><h2>{title}</h2><div className="policy-badges">{badges.map((badge) => <span key={badge}>{badge}</span>)}</div></div><button className="icon-button"><MoreHorizontal size={17} /></button></div><div className="policy-config-body"><p>{description}</p><h3>Constraints</h3><div className="constraint-list">{constraints.map(([label, value]) => <div key={label}><span>{label}</span><code>{value}</code></div>)}</div><div className="policy-note"><span>•</span>{note}</div><h3>Exceptions (reason + expiry, audited)</h3><p className="exceptions-copy">{exceptions}</p></div></div>; }

function Reports() { return <>
  <PageHeader eyebrow="Govern / reporting" title="Reports" description="Exports never contain private keys, credentials or full file contents." />
  <SectionCard title="Export"><div className="export-panel"><label>Scan</label><select defaultValue="services-java"><option>services-java · history · 9bbdcb1 · Dec 07, 2026, 06:25 PM · 5 active</option><option>webapp-python · history · a84fc12 · Dec 07, 2026, 05:20 PM · 4 active</option></select><div className="export-policy"><span>Policy <strong>FAIL</strong> · rule pack 2026.12.1 · ref HEAD</span></div><div className="export-options"><ExportCard title="Download HTML report" detail="Self-contained, no external assets" /><ExportCard title="Download JSON" detail="Canonical schema cryptolens.report/v1" /><ExportCard title="Download SARIF 2.1.0" detail="Code-scanning tools" /><ExportCard title="Download CycloneDX CBOM 1.6" detail="Cryptographic bill of materials" /></div></div></SectionCard>
  <SectionCard title="CLI equivalents"><div className="cli-equivalents"><code>cryptolens scan ./repo --format json --output report.json</code><code>cryptolens scan ./repo --policy policies/default.yaml --format html --output report.html</code><code>cryptolens scan ./repo --format sarif --output cryptolens.sarif</code><code>cryptolens scan ./repo --format cbom --output cbom.cdx.json</code></div></SectionCard>
</>; }
function ExportCard({ title, detail }: { title: string; detail: string }) { return <button className="export-card"><strong>{title}</strong><span>{detail}</span><Download size={14} /></button>; }

const settingGroups = [{ title: 'Scan limits', rows: [['Max file size', '2.0 MiB'], ['Max files / snapshot', '50,000'], ['Max bytes / snapshot', '512.0 MiB'], ['Workers', '2'], ['Queue size', '16'], ['Per-scan timeout', '30m0s']] }, { title: 'Ignore paths (defaults)', chips: ['node_modules/', 'bower_components/', '.git/', '.venv/', 'venv/', '__pycache__/', '*.min.js', '*.map', '.cryptolens/'], note: 'Add more per scan in the New scan form. Archives are never extracted; symlinks are never followed.' }, { title: 'Data & retention', rows: [['Retention', '90 days (latest scan per repo kept)'], ['Data directory', '/data'], ['Workspace roots', '/repos']] }, { title: 'Security model', rows: [['Bind address', '0.0.0.0:8080'], ['API token auth', 'disabled (loopback only)'], ['Telemetry', 'off'], ['Outbound network', 'on — HTTPS to allowed Git hosts only'], ['Remote Git import', 'enabled · hosts github.com, gitlab.com, bitbucket.org · public addresses only · limit 1.0 GiB / 10m0s · credentials fields configured'], ['Version', '0.1.0-dev · rule pack 2026.12.1 (182 rules)']] }, { title: 'Auto-scan scheduler', rows: [['Interval', 'disabled']], note: 'Set CRYPTOLENS_AUTO_SCAN_INTERVAL (e.g. 24h, 6h) to re-scan all repos automatically.' }, { title: 'Webhook notifications', rows: [['Webhook', 'not configured']], note: 'Set CRYPTOLENS_WEBHOOK_URL to receive a JSON POST on each scan completion.' }];
function Settings() { return <>
  <PageHeader eyebrow="Govern / workspace" title="Settings" description="Server settings are read-only here; configure them with flags or CRYPTOLENS_* environment variables." />
  <div className="settings-notice"><Settings2 size={16} /><span>These values describe the active scanner configuration. Changes are intentionally managed outside the web console.</span><button className="text-button">View configuration guide <ArrowRight size={14} /></button></div>
  <div className="settings-card-grid">{settingGroups.map((group) => <SettingConfigCard key={group.title} group={group} />)}<SettingConfigCard group={{ title: 'Appearance', rows: [['Theme', 'Light'], ['Density', 'Comfortable'], ['Date format', 'Dec 07, 2026']] }} /></div>
</>; }
function SettingConfigCard({ group }: { group: { title: string; rows?: string[][]; chips?: string[]; note?: string } }) { return <section className="setting-config-card"><div className="setting-config-header"><h2>{group.title}</h2><MoreHorizontal size={16} /></div>{group.rows && <div className="setting-rows">{group.rows.map(([label, value]) => <div key={label}><span>{label}</span><strong>{value}</strong></div>)}</div>}{group.chips && <div className="setting-chips">{group.chips.map((chip) => <code key={chip}>{chip}</code>)}</div>}{group.note && <p className="setting-note">{group.note}</p>}</section>; }

function CommandPalette({ onClose, onNavigate }: { onClose: () => void; onNavigate: (page: PageKey) => void }) { return <div className="modal-backdrop" onClick={onClose}><div className="command-palette" onClick={(event) => event.stopPropagation()}><div className="command-search"><Search size={17} /><input autoFocus placeholder="Search pages and actions" /><kbd>Esc</kbd></div><div className="command-section"><span>Navigate</span>{(['Overview', 'Findings', 'Migration Planner', 'Reports'] as PageKey[]).map((page) => <button key={page} onClick={() => { onNavigate(page); onClose(); }}><ArrowRight size={15} /><span>{page}</span><kbd>↵</kbd></button>)}</div><div className="command-footer"><span><Command size={13} />K</span><span>to open quick actions</span></div></div></div>; }

export default App;
