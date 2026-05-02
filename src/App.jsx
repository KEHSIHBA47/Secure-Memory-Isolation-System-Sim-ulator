import React, { useState, useEffect, useRef, useCallback, useMemo } from 'react';
import { Shield, ShieldAlert, Cpu, MemoryStick, Activity, TerminalSquare, AlertTriangle, Play, Square, X, Check, Lock, Unlock, Database } from 'lucide-react';

// --- Constants & Initial Data ---
const MEMORY_SIZE = 32 * 1024; // 32KB Total Virtual Memory per process for sim
const PAGE_SIZE = 1024; // 1KB page size
const NUM_FRAMES = 32; // Physical frames

const INITIAL_PROCESSES = [
  {
    pid: 101,
    name: 'system_daemon',
    state: 'Running',
    base: 0x0000,
    limit: 0x1FFF, // 8KB
    pageTable: [0, 1, 2, 3, 4, 5, 6, 7], // maps to frames 0-7
    segments: { code: '2KB', data: '1KB', heap: '2KB', stack: '3KB' }
  },
  {
    pid: 102,
    name: 'user_app_main',
    state: 'Running',
    base: 0x2000,
    limit: 0x3FFF, // 8KB
    pageTable: [8, 9, 10, 11, null, null, 14, 15], 
    segments: { code: '3KB', data: '1KB', heap: '2KB', stack: '2KB' }
  },
  {
    pid: 103,
    name: 'background_worker',
    state: 'Blocked',
    base: 0x4000,
    limit: 0x5FFF, // 8KB
    pageTable: [16, 17, 18, 19, 20, null, null, null],
    segments: { code: '1KB', data: '2KB', heap: '1KB', stack: '1KB' }
  }
];

// --- Utility Functions ---
const toHex = (num) => `0x${num.toString(16).padStart(4, '0').toUpperCase()}`;
const getTimestamp = () => new Date().toISOString().split('T')[1].slice(0, -1);

export default function App() {
  // --- State ---
  const [activeTab, setActiveTab] = useState('dashboard');
  const [processes, setProcesses] = useState(INITIAL_PROCESSES);
  const [frames, setFrames] = useState(Array(NUM_FRAMES).fill(null));
  const [logs, setLogs] = useState([]);
  const [threatLevel, setThreatLevel] = useState(0);
  const [violationStats, setViolationStats] = useState([0,0,0,0,0,0,0,0,0,0]);

  // Protections
  const [protections, setProtections] = useState({
    baseLimit: true,
    paging: true,
    mmio: true,
    writeProtect: true,
    aslr: true
  });

  // Access Simulator State
  const [simPid, setSimPid] = useState(101);
  const [simAddress, setSimAddress] = useState('0x0000');
  const [simType, setSimType] = useState('Read');
  const [simFlash, setSimFlash] = useState(null); // 'allowed' | 'denied'

  // Initialize Physical Memory Frames from processes
  useEffect(() => {
    let newFrames = Array(NUM_FRAMES).fill(null);
    processes.forEach(p => {
      p.pageTable.forEach((frame, page) => {
        if (frame !== null && frame < NUM_FRAMES) {
          newFrames[frame] = { pid: p.pid, page };
        }
      });
    });
    setFrames(newFrames);
  }, [processes]);

  const addLog = (pid, address, type, verdict, reason = '') => {
    setLogs(prev => [{ id: Date.now() + Math.random(), time: getTimestamp(), pid, address, type, verdict, reason }, ...prev].slice(0, 50));
    if (verdict === 'DENIED') {
      setViolationStats(prev => {
        const next = [...prev];
        next.shift();
        next.push((next[next.length - 1] || 0) + 1);
        return next;
      });
      setThreatLevel(prev => Math.min(100, prev + 15));
    }
  };

  // --- Handlers ---
  const toggleProtection = (key) => {
    setProtections(prev => ({ ...prev, [key]: !prev[key] }));
    addLog('SYS', 'N/A', 'CONFIG', 'ALLOWED', `${key} changed to ${!protections[key]}`);
  };

  const terminateProcess = (pid) => {
    setProcesses(prev => prev.filter(p => p.pid !== pid));
    addLog('SYS', 'N/A', 'KILL', 'ALLOWED', `Terminated PID ${pid}`);
  };

  const launchProcess = () => {
    const newPid = Math.max(100, ...processes.map(p => p.pid)) + 1;
    const base = processes.length * 0x2000;
    const newProcess = {
      pid: newPid,
      name: `proc_${Math.floor(Math.random()*1000)}`,
      state: 'Running',
      base: base,
      limit: base + 0x1FFF,
      pageTable: Array(8).fill(null).map((_, i) => {
        // Find free frame
        const freeIdx = frames.findIndex((f, idx) => f === null && idx >= 20); // Just mock assignment
        return (Math.random() > 0.3) ? Math.floor(Math.random() * 32) : null; 
      }),
      segments: { code: '1KB', data: '1KB', heap: '1KB', stack: '1KB' }
    };
    // Re-evaluate frames correctly
    let nextFrame = 0;
    newProcess.pageTable = newProcess.pageTable.map((_, i) => {
       while(nextFrame < NUM_FRAMES && frames[nextFrame] !== null) nextFrame++;
       if (nextFrame < NUM_FRAMES && Math.random() > 0.2) {
         let allocated = nextFrame;
         nextFrame++;
         return allocated;
       }
       return null;
    });

    setProcesses(prev => [...prev, newProcess]);
    addLog('SYS', 'N/A', 'FORK', 'ALLOWED', `Launched PID ${newPid}`);
  };

  const handleSimulateAccess = (e) => {
    e.preventDefault();
    const process = processes.find(p => p.pid === parseInt(simPid));
    if (!process) return;

    let addrNum = parseInt(simAddress, 16);
    if (isNaN(addrNum)) {
      setSimFlash('denied');
      return;
    }

    // Checking protections
    let allowed = true;
    let reason = '';

    // 1. Base/Limit Check
    if (protections.baseLimit) {
      if (addrNum < process.base || addrNum > process.limit) {
        allowed = false;
        reason = 'Segmentation Fault: Out of Bounds';
      }
    }

    // 2. Page Table Isolation Check
    if (allowed && protections.paging) {
      const relativeAddr = addrNum - process.base;
      const pageNumber = Math.floor(relativeAddr / PAGE_SIZE);
      if (pageNumber < 0 || pageNumber >= process.pageTable.length || process.pageTable[pageNumber] === null) {
        allowed = false;
        reason = 'Page Fault: Unmapped Page';
      }
    }

    // 3. Write Protection Check
    if (allowed && protections.writeProtect && simType === 'Write') {
      // Mock write protection on first page (code segment)
      const relativeAddr = addrNum - process.base;
      const pageNumber = Math.floor(relativeAddr / PAGE_SIZE);
      if (pageNumber === 0) {
        allowed = false;
        reason = 'Protection Fault: Read-Only Page';
      }
    }

    if (allowed) {
      setSimFlash('allowed');
      addLog(process.pid, simAddress, simType, 'ALLOWED', 'Access OK');
    } else {
      setSimFlash('denied');
      addLog(process.pid, simAddress, simType, 'DENIED', reason);
    }

    setTimeout(() => setSimFlash(null), 800);
  };

  const simulateAttack = (type) => {
    let success = false;
    let reason = '';

    if (type === 'BufferOverflow') {
      if (protections.baseLimit && protections.writeProtect) {
         success = false;
         reason = 'Blocked by Limit Register & Write Protection';
      } else {
         success = true;
      }
    } else if (type === 'CrossProcess') {
      if (protections.paging) {
        success = false;
        reason = 'Blocked by Paging Isolation (No shared frames)';
      } else {
        success = true;
      }
    } else if (type === 'PrivilegeEscalation') {
      if (protections.mmio && protections.aslr) {
        success = false;
        reason = 'Blocked by Kernel Guard & ASLR';
      } else {
        success = true;
      }
    }

    addLog('ATTACKER', '0x????', 'EXPLOIT', success ? 'SUCCESS' : 'DENIED', reason || 'Exploit Executed');
    if (success) {
      setSimFlash('denied'); // Flash red on successful attack (bad for system)
      setThreatLevel(100);
      alert(`CRITICAL BREACH: ${type} succeeded! System compromised.`);
    } else {
      setSimFlash('allowed'); // Flash green to show system protected it
    }
    setTimeout(() => setSimFlash(null), 800);
  };

  // --- Components ---
  const NavItem = ({ id, icon: Icon, label }) => (
    <button
      onClick={() => setActiveTab(id)}
      className={`w-full flex items-center space-x-3 px-4 py-3 rounded-lg transition-all ${
        activeTab === id 
          ? 'bg-cyber-card border border-cyber-cyan shadow-neon-cyan text-cyber-cyan' 
          : 'text-gray-400 hover:bg-gray-800 hover:text-white'
      }`}
    >
      <Icon size={20} />
      <span>{label}</span>
    </button>
  );

  const StatCard = ({ title, value, color }) => (
    <div className={`bg-cyber-card p-4 rounded-xl border border-gray-800 shadow-[0_0_15px_rgba(0,0,0,0.5)]`}>
      <h3 className="text-gray-400 text-sm font-semibold mb-1">{title}</h3>
      <div className={`text-3xl font-bold text-${color}`}>{value}</div>
    </div>
  );

  return (
    <div className="flex h-screen overflow-hidden bg-cyber-bg text-gray-300 font-mono scanlines">
      {/* Sidebar */}
      <aside className="w-64 bg-[#050810] border-r border-gray-800 flex flex-col z-10 relative">
        <div className="p-6 border-b border-gray-800">
          <div className="flex items-center space-x-2 text-cyber-green mb-1">
            <Shield className="animate-pulse" />
            <h1 className="text-xl font-bold tracking-wider">SEC-MEM<span className="text-white">.OS</span></h1>
          </div>
          <p className="text-xs text-gray-500">Isolation Simulator v3.1</p>
        </div>
        <nav className="flex-1 p-4 space-y-2">
          <NavItem id="dashboard" icon={Activity} label="Dashboard" />
          <NavItem id="processes" icon={Cpu} label="Process Manager" />
          <NavItem id="paging" icon={Database} label="Page Tables" />
          <NavItem id="attack" icon={ShieldAlert} label="Attack Sim" />
          <NavItem id="logs" icon={TerminalSquare} label="Audit Logs" />
        </nav>
        <div className="p-4 border-t border-gray-800">
           <div className="text-xs text-gray-500 mb-2 flex justify-between">
             <span>THREAT LEVEL</span>
             <span className={`${threatLevel > 70 ? 'text-cyber-red' : threatLevel > 30 ? 'text-yellow-400' : 'text-cyber-green'}`}>{threatLevel}%</span>
           </div>
           <div className="h-2 w-full bg-gray-800 rounded-full overflow-hidden">
             <div 
               className={`h-full transition-all duration-500 ${threatLevel > 70 ? 'bg-cyber-red' : threatLevel > 30 ? 'bg-yellow-400' : 'bg-cyber-green'}`}
               style={{ width: `${threatLevel}%` }}
             />
           </div>
        </div>
      </aside>

      {/* Main Content */}
      <main className="flex-1 flex flex-col relative z-0 overflow-y-auto">
        
        {/* Top Header */}
        <header className="h-16 border-b border-gray-800 flex items-center justify-between px-8 bg-[#050810]/50 backdrop-blur-sm sticky top-0 z-20">
          <h2 className="text-xl font-bold text-white capitalize">{activeTab.replace('-', ' ')}</h2>
          <div className="flex items-center space-x-4">
            <div className="flex items-center space-x-2">
              <div className="w-2 h-2 rounded-full bg-cyber-green animate-pulse" />
              <span className="text-xs text-cyber-green">SYSTEM SECURE</span>
            </div>
            <div className="text-xs text-gray-500 font-mono">
              MEM: {Math.round((frames.filter(f => f !== null).length / NUM_FRAMES) * 100)}%
            </div>
          </div>
        </header>

        {/* Dynamic Content */}
        <div className="p-8 flex-1">
          
          {/* DASHBOARD */}
          {activeTab === 'dashboard' && (
            <div className="space-y-8 animate-in fade-in duration-500">
              <div className="grid grid-cols-1 md:grid-cols-4 gap-6">
                <StatCard title="Active Processes" value={processes.length} color="white" />
                <StatCard title="Memory Usage" value={`${Math.round((frames.filter(f => f !== null).length / NUM_FRAMES) * 100)}%`} color="cyber-cyan" />
                <StatCard title="Blocked Attacks" value={logs.filter(l => l.verdict === 'DENIED').length} color="cyber-green" />
                <StatCard title="Security Score" value={`${100 - threatLevel}`} color={threatLevel < 30 ? "cyber-green" : "cyber-red"} />
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
                {/* Protection Mechanisms */}
                <div className="bg-cyber-card rounded-xl border border-gray-800 p-6 shadow-lg">
                  <h3 className="text-lg font-bold text-white mb-6 flex items-center"><Lock className="mr-2 text-cyber-purple"/> Protection Mechanisms</h3>
                  <div className="space-y-4">
                    {Object.entries(protections).map(([key, isEnabled]) => (
                      <div key={key} className="flex items-center justify-between p-3 rounded-lg bg-[#0a0e1a] border border-gray-800">
                        <div>
                          <p className="font-semibold text-gray-200 capitalize">{key.replace(/([A-Z])/g, ' $1').trim()}</p>
                          <p className="text-xs text-gray-500">
                            {key === 'baseLimit' && 'Prevents memory access outside allocated bounds.'}
                            {key === 'paging' && 'Isolates process memory into distinct physical frames.'}
                            {key === 'mmio' && 'Guards memory-mapped I/O and kernel space.'}
                            {key === 'writeProtect' && 'Prevents modification of read-only segments (Code).'}
                            {key === 'aslr' && 'Randomizes memory layout to prevent exploits.'}
                          </p>
                        </div>
                        <button 
                          onClick={() => toggleProtection(key)}
                          className={`relative inline-flex h-6 w-11 items-center rounded-full transition-colors ${isEnabled ? 'bg-cyber-green' : 'bg-gray-600'}`}
                        >
                          <span className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform ${isEnabled ? 'translate-x-6' : 'translate-x-1'}`} />
                        </button>
                      </div>
                    ))}
                  </div>
                </div>

                {/* Real-time Monitor Graph */}
                <div className="bg-cyber-card rounded-xl border border-gray-800 p-6 shadow-lg flex flex-col">
                  <h3 className="text-lg font-bold text-white mb-6 flex items-center"><Activity className="mr-2 text-cyber-cyan"/> Violation Monitor</h3>
                  <div className="flex-1 relative border-l border-b border-gray-700 min-h-[200px] flex items-end">
                    <svg className="w-full h-full absolute inset-0" viewBox="0 0 100 100" preserveAspectRatio="none">
                      <polyline
                        fill="none"
                        stroke="#ff3366"
                        strokeWidth="2"
                        points={violationStats.map((val, i) => `${i * 11.1},${100 - (val * 10)}`).join(' ')}
                      />
                      <polygon
                        fill="rgba(255, 51, 102, 0.1)"
                        points={`0,100 ${violationStats.map((val, i) => `${i * 11.1},${100 - (val * 10)}`).join(' ')} 100,100`}
                      />
                    </svg>
                  </div>
                  <div className="mt-4 flex justify-between text-xs text-gray-500">
                    <span>T-10s</span>
                    <span>Live</span>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* PROCESS MANAGER */}
          {activeTab === 'processes' && (
            <div className="space-y-6 animate-in fade-in duration-500">
              <div className="flex justify-between items-center mb-6">
                <h3 className="text-lg text-white font-bold">Memory Layout</h3>
                <button onClick={launchProcess} className="px-4 py-2 bg-cyber-green text-black font-bold rounded-lg hover:bg-[#00cc66] transition-colors flex items-center">
                  <Play size={16} className="mr-2" /> Launch Process
                </button>
              </div>
              
              <div className="grid grid-cols-1 lg:grid-cols-2 xl:grid-cols-3 gap-6">
                {processes.map(p => (
                  <div key={p.pid} className="bg-cyber-card border border-gray-700 rounded-xl overflow-hidden hover:border-cyber-cyan transition-colors shadow-lg">
                    <div className="p-4 border-b border-gray-800 flex justify-between items-center">
                      <div className="flex items-center space-x-2">
                        <div className={`w-2 h-2 rounded-full ${p.state === 'Running' ? 'bg-cyber-green animate-pulse' : 'bg-yellow-500'}`} />
                        <span className="font-bold text-white">{p.name}</span>
                      </div>
                      <span className="text-xs text-gray-500">PID: {p.pid}</span>
                    </div>
                    
                    <div className="p-4 space-y-4">
                      <div className="flex justify-between text-xs">
                        <span className="text-gray-400">Base: <span className="text-cyber-cyan font-mono">{toHex(p.base)}</span></span>
                        <span className="text-gray-400">Limit: <span className="text-cyber-purple font-mono">{toHex(p.limit)}</span></span>
                      </div>

                      {/* Segments Visualization */}
                      <div className="space-y-2">
                        <div className="text-xs text-gray-500 mb-1">Segments</div>
                        <div className="flex h-12 w-full rounded-md overflow-hidden text-xs text-black font-bold text-center leading-[3rem]">
                          <div className="bg-[#00d4ff] flex-1" title={`Code: ${p.segments.code}`}>CODE</div>
                          <div className="bg-[#7c3aed] flex-1 text-white" title={`Data: ${p.segments.data}`}>DATA</div>
                          <div className="bg-[#ffaa00] flex-1" title={`Heap: ${p.segments.heap}`}>HEAP</div>
                          <div className="bg-[#ff3366] flex-1 text-white" title={`Stack: ${p.segments.stack}`}>STACK</div>
                        </div>
                      </div>

                      <div className="pt-4 flex justify-end">
                        <button onClick={() => terminateProcess(p.pid)} className="text-red-400 hover:text-red-300 flex items-center text-xs">
                          <X size={14} className="mr-1" /> Terminate
                        </button>
                      </div>
                    </div>
                  </div>
                ))}
              </div>

              {/* Interactive Memory Access Controller */}
              <div className="mt-8 bg-[#111827] border border-gray-800 rounded-xl p-6 relative overflow-hidden">
                <div className={`absolute inset-0 pointer-events-none transition-opacity duration-300 ${simFlash === 'allowed' ? 'bg-cyber-green/20' : simFlash === 'denied' ? 'bg-cyber-red/20' : 'opacity-0'}`} />
                <h3 className="text-white font-bold mb-4 flex items-center"><MemoryStick className="mr-2 text-cyber-green"/> Memory Access Controller</h3>
                <form onSubmit={handleSimulateAccess} className="flex flex-wrap gap-4 items-end relative z-10">
                  <div className="flex-1 min-w-[200px]">
                    <label className="block text-xs text-gray-500 mb-1">Target Process</label>
                    <select value={simPid} onChange={e => setSimPid(e.target.value)} className="w-full bg-[#0a0e1a] border border-gray-700 rounded-md p-2 text-white focus:border-cyber-cyan outline-none">
                      {processes.map(p => <option key={p.pid} value={p.pid}>{p.name} (PID: {p.pid})</option>)}
                    </select>
                  </div>
                  <div className="flex-1 min-w-[200px]">
                    <label className="block text-xs text-gray-500 mb-1">Virtual Address (Hex)</label>
                    <input type="text" value={simAddress} onChange={e => setSimAddress(e.target.value)} placeholder="0x0000" className="w-full bg-[#0a0e1a] border border-gray-700 rounded-md p-2 text-cyber-cyan font-mono focus:border-cyber-cyan outline-none" />
                  </div>
                  <div className="w-[120px]">
                    <label className="block text-xs text-gray-500 mb-1">Access</label>
                    <select value={simType} onChange={e => setSimType(e.target.value)} className="w-full bg-[#0a0e1a] border border-gray-700 rounded-md p-2 text-white focus:border-cyber-cyan outline-none">
                      <option>Read</option>
                      <option>Write</option>
                      <option>Execute</option>
                    </select>
                  </div>
                  <button type="submit" className="px-6 py-2 bg-gray-800 text-white font-bold rounded-md hover:bg-gray-700 border border-gray-600 transition-colors">
                    Request Access
                  </button>
                </form>
              </div>
            </div>
          )}

          {/* PAGE TABLES */}
          {activeTab === 'paging' && (
            <div className="space-y-8 animate-in fade-in duration-500">
              <div className="bg-cyber-card border border-gray-800 rounded-xl p-6">
                 <h3 className="text-white font-bold mb-4">Physical Memory Frames</h3>
                 <div className="grid grid-cols-4 md:grid-cols-8 gap-2">
                   {frames.map((frame, idx) => (
                     <div key={idx} className={`p-2 rounded border text-center relative group ${
                       frame !== null 
                        ? `bg-[#0a0e1a] border-cyber-cyan text-cyber-cyan` 
                        : `bg-[#0a0e1a] border-gray-800 text-gray-700`
                     }`}>
                       <div className="text-[10px] mb-1">Frame {idx}</div>
                       <div className="font-bold text-xs">{frame !== null ? `P${frame.pid}` : 'FREE'}</div>
                       
                       {/* Tooltip */}
                       {frame !== null && (
                         <div className="absolute -top-10 left-1/2 transform -translate-x-1/2 bg-black text-white text-[10px] px-2 py-1 rounded opacity-0 group-hover:opacity-100 whitespace-nowrap z-50 pointer-events-none">
                           Virtual Page {frame.page}
                         </div>
                       )}
                     </div>
                   ))}
                 </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
                {processes.map(p => (
                  <div key={p.pid} className="bg-cyber-card border border-gray-800 rounded-xl p-4">
                    <h4 className="text-white text-sm font-bold border-b border-gray-800 pb-2 mb-3 text-center">{p.name} Page Table</h4>
                    <div className="space-y-1">
                      <div className="flex justify-between text-[10px] text-gray-500 px-2">
                        <span>Page</span>
                        <span>Frame</span>
                      </div>
                      {p.pageTable.map((frame, idx) => (
                        <div key={idx} className="flex justify-between items-center text-xs p-1 px-2 bg-[#0a0e1a] rounded border border-gray-800">
                          <span className="text-gray-400">{idx}</span>
                          {frame !== null ? (
                            <span className="text-cyber-green font-mono">0x{frame.toString(16).padStart(2,'0')}</span>
                          ) : (
                            <span className="text-red-500">-</span>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* ATTACK SIMULATOR */}
          {activeTab === 'attack' && (
            <div className="space-y-6 animate-in fade-in duration-500 max-w-4xl mx-auto">
              <div className="bg-cyber-card border border-cyber-red/30 shadow-[0_0_20px_rgba(255,51,102,0.1)] rounded-xl p-8">
                <div className="flex items-center space-x-3 mb-6">
                  <AlertTriangle className="text-cyber-red w-8 h-8" />
                  <h2 className="text-2xl font-bold text-white">Exploit Framework</h2>
                </div>
                <p className="text-gray-400 mb-8 text-sm">Attempt to compromise the system by bypassing memory isolation controls. Success depends on the current state of Protection Mechanisms in the Dashboard.</p>
                
                <div className="space-y-6">
                  {/* Attack 1 */}
                  <div className="bg-[#0a0e1a] border border-gray-800 rounded-lg p-5 flex items-center justify-between group hover:border-cyber-red transition-colors">
                    <div>
                      <h4 className="text-white font-bold text-lg mb-1 group-hover:text-cyber-red transition-colors">Buffer Overflow</h4>
                      <p className="text-sm text-gray-500">Attempt to write outside allocated variable bounds into adjacent process space.</p>
                    </div>
                    <button onClick={() => simulateAttack('BufferOverflow')} className="px-6 py-2 bg-red-900/50 text-red-400 hover:bg-cyber-red hover:text-white border border-red-800 rounded font-bold transition-all ml-4 shrink-0">
                      EXECUTE
                    </button>
                  </div>

                  {/* Attack 2 */}
                  <div className="bg-[#0a0e1a] border border-gray-800 rounded-lg p-5 flex items-center justify-between group hover:border-cyber-purple transition-colors">
                    <div>
                      <h4 className="text-white font-bold text-lg mb-1 group-hover:text-cyber-purple transition-colors">Cross-Process Read</h4>
                      <p className="text-sm text-gray-500">Attempt to read sensitive data directly from another process's physical frames.</p>
                    </div>
                    <button onClick={() => simulateAttack('CrossProcess')} className="px-6 py-2 bg-purple-900/50 text-purple-400 hover:bg-cyber-purple hover:text-white border border-purple-800 rounded font-bold transition-all ml-4 shrink-0">
                      EXECUTE
                    </button>
                  </div>

                  {/* Attack 3 */}
                  <div className="bg-[#0a0e1a] border border-gray-800 rounded-lg p-5 flex items-center justify-between group hover:border-cyber-cyan transition-colors">
                    <div>
                      <h4 className="text-white font-bold text-lg mb-1 group-hover:text-cyber-cyan transition-colors">Privilege Escalation</h4>
                      <p className="text-sm text-gray-500">Attempt to modify kernel data structures via memory-mapped I/O exploits.</p>
                    </div>
                    <button onClick={() => simulateAttack('PrivilegeEscalation')} className="px-6 py-2 bg-cyan-900/50 text-cyan-400 hover:bg-cyber-cyan hover:text-white border border-cyan-800 rounded font-bold transition-all ml-4 shrink-0">
                      EXECUTE
                    </button>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* AUDIT LOG */}
          {activeTab === 'logs' && (
            <div className="animate-in fade-in duration-500 h-full flex flex-col">
              <div className="bg-[#050810] border border-gray-800 rounded-xl flex-1 flex flex-col overflow-hidden shadow-neon-green">
                <div className="bg-[#111827] px-4 py-2 border-b border-gray-800 flex items-center space-x-2">
                  <TerminalSquare size={16} className="text-gray-400" />
                  <span className="text-xs text-gray-400">/var/log/secure_mem.log</span>
                </div>
                <div className="p-4 flex-1 overflow-y-auto font-mono text-[13px] leading-relaxed">
                  {logs.length === 0 ? (
                    <div className="text-gray-600 italic">Waiting for system events...</div>
                  ) : (
                    logs.map(log => (
                      <div key={log.id} className={`mb-1 flex space-x-3 ${log.verdict === 'DENIED' ? 'text-cyber-red' : log.verdict === 'SUCCESS' ? 'text-cyber-purple' : 'text-cyber-green'}`}>
                        <span className="text-gray-500 shrink-0">[{log.time}]</span>
                        <span className="text-blue-400 w-16 shrink-0">PID:{log.pid}</span>
                        <span className="text-yellow-200 w-16 shrink-0">{log.type}</span>
                        <span className="text-gray-400 w-16 shrink-0">{log.address}</span>
                        <span className="font-bold w-20 shrink-0">[{log.verdict}]</span>
                        <span className="text-gray-300 truncate">{log.reason}</span>
                      </div>
                    ))
                  )}
                  <div className="text-gray-400 mt-2 blink-cursor">_</div>
                </div>
              </div>
            </div>
          )}

        </div>
      </main>
    </div>
  );
}
