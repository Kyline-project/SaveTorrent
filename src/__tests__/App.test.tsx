import { render, screen, fireEvent, waitFor } from "@testing-library/react";
import { describe, it, expect, vi, beforeEach } from "vitest";
import App from "../App";
import { api } from "../api/tauri";
import type {
  AppSettings,
  DownloadSessionSnapshot,
  EnvDiagnosticsReport,
} from "../types/models";

vi.mock("../api/tauri", async () => {
  const actual = await vi.importActual<typeof import("../api/tauri")>(
    "../api/tauri"
  );
  return {
    ...actual,
    api: {
      getMonitorSnapshot: vi.fn(),
      clearMonitorLogs: vi.fn(),
      runLocalFileInSandbox: vi.fn(),
      takePendingLaunchInputs: vi.fn(() => Promise.resolve([])),
      getEnvDiagnostics: vi.fn(),
      getSettings: vi.fn(),
      updateSettings: vi.fn(),
      toggleAltSpeed: vi.fn(),
      precheckTorrentFile: vi.fn(),
      precheckTorrentBytes: vi.fn(),
      precheckMagnet: vi.fn(),
      startQuarantineDownload: vi.fn(),
      getSessionSnapshot: vi.fn(),
      listSessions: vi.fn(),
      selectSession: vi.fn(),
      removeSession: vi.fn(),
      addCategory: vi.fn(),
      setSessionCategory: vi.fn(),
      setSessionTags: vi.fn(),
      moveQueuePosition: vi.fn(),
      setSessionSpeedLimit: vi.fn(),
      addTracker: vi.fn(),
      removeTracker: vi.fn(),
      setDownloadPaused: vi.fn(),
      resolveThreatDecision: vi.fn(),
      emergencyAbortAndPurge: vi.fn(),
      runFileInSandbox: vi.fn(),
      releaseVerifiedFiles: vi.fn(),
      exportReport: vi.fn(),
      createTorrent: vi.fn(),
      onSessionSnapshot: vi.fn(() => Promise.resolve(() => {})),
      onSessionsSnapshot: vi.fn(() => Promise.resolve(() => {})),
      onMonitorLog: vi.fn(() => Promise.resolve(() => {})),
      onMonitorSandbox: vi.fn(() => Promise.resolve(() => {})),
    },
  };
});

const mockSettings: AppSettings = {
  quarantineDir: "/home/user/.local/share/savetorrent/quarantine",
  downloadsDir: "/home/user/Downloads",
  sandboxTimeoutSecs: 20,
  sandboxMemoryLimitMb: 1024,
  enableHashReputation: false,
  allowFileCloudUpload: false,
  virustotalApiKey: null,
  customYaraRules: "",
  downloadLimitKbps: 0,
  altDownloadLimitKbps: 512,
  altSpeedEnabled: false,
  enableDht: true,
  enableLsd: true,
  enableUpnp: false,
  listenPort: 0,
  maxPeersPerTorrent: 80,
  proxyUrl: null,
};

const mockDiagnostics: EnvDiagnosticsReport = {
  osName: "linux",
  arch: "x86_64",
  allCriticalReady: true,
  items: [
    {
      id: "clamav",
      name: "Антивирус ClamAV",
      available: true,
      status: "ready",
      versionOrDetail: "/usr/bin/clamscan",
      installHint: null,
    },
    {
      id: "innoextract",
      name: "Распаковщик Inno Setup",
      available: false,
      status: "optional",
      versionOrDetail: "Не установлен",
      installHint: "sudo pacman -S innoextract",
    },
  ],
};

describe("SaveTorrent UI workflow", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(api.takePendingLaunchInputs).mockResolvedValue([]);
    vi.mocked(api.getSettings).mockResolvedValue(mockSettings);
    vi.mocked(api.getEnvDiagnostics).mockResolvedValue(mockDiagnostics);
    vi.mocked(api.getSessionSnapshot).mockResolvedValue(null);
    vi.mocked(api.getMonitorSnapshot).mockResolvedValue({
      logs: [],
      sandbox: {
        running: false,
        sessionId: null,
        fileId: null,
        fileName: null,
        backend: "Linux bubblewrap (bwrap)",
        runnerCommand: null,
        isolationFlags: ["--unshare-all", "--unshare-net"],
        startedAt: null,
        durationMs: 0,
        exitCode: null,
        timedOut: false,
        status: null,
        spawnedProcesses: [],
        fileChanges: [],
        networkAttempts: [],
        riskFlags: [],
      },
    });
    vi.mocked(api.listSessions).mockResolvedValue({
      sessions: [],
      activeSessionId: null,
      globalDownloadBps: 0,
      altSpeedEnabled: false,
      effectiveLimitKbps: 0,
      categories: ["Игры", "Фильмы", "Софт", "Документы"],
    });
  });

  it("renders startup environment diagnostics with install hints", async () => {
    render(<App />);
    expect(await screen.findByText(/Антивирус ClamAV/i)).toBeInTheDocument();
    expect(screen.getByText(/sudo pacman -S innoextract/i)).toBeInTheDocument();
  });

  it("displays trackerless warning when .torrent has no announce tracker key", async () => {
    vi.mocked(api.precheckMagnet).mockResolvedValue({
      precheckToken: "tok-notracker",
      torrentName: "DHT_Only_Bundle",
      infoHash: "f".repeat(40),
      totalSizeBytes: 2048,
      pieceLength: 16384,
      trackersCount: 0,
      trackers: [],
      isPrivate: false,
      trackerWarning:
        "В .torrent-файле отсутствует ключ трекера (announce) — поиск пиров возможен только через DHT.",
      files: [
        {
          fileId: 0,
          rawPath: "notes.txt",
          sanitizedRelativePath: "notes.txt",
          displayName: "notes.txt",
          sizeBytes: 2048,
          extension: "txt",
          precheckStatus: "green",
          recommendedSelected: true,
          dependencyHint: null,
          alerts: [],
        },
      ],
    });

    render(<App />);
    const input = await screen.findByPlaceholderText(/magnet:\?xt=urn:btih:/i);
    fireEvent.change(input, {
      target: {
        value: "magnet:?xt=urn:btih:ffffffffffffffffffffffffffffffffffffffff",
      },
    });
    fireEvent.click(screen.getByRole("button", { name: /Проверить Magnet/i }));

    expect(
      await screen.findByText(/отсутствует ключ трекера \(announce\)/i)
    ).toBeInTheDocument();
  });

  it("handles Red threat auto-pause prompt with dependency warning and exclusion action", async () => {
    const pausedSnap: DownloadSessionSnapshot = {
      sessionId: "sess-1",
      torrentName: "Game_Bundle",
      infoHash: "a".repeat(40),
      phase: "pausedOnThreat",
      downloadSpeedBps: 0,
      downloadedBytes: 2048,
      totalSelectedBytes: 4096,
      activeFileId: 1,
      threatPrompt: {
        fileId: 1,
        fileName: "steam_api64.dll",
        reasons: ["ClamAV обнаружил сигнатуру Win.Trojan.Agent"],
        dependencyWarning:
          "Динамическая библиотека (.dll): удаление может нарушить запуск программы.",
      },
      files: [
        {
          fileId: 0,
          displayName: "readme.txt",
          sanitizedRelativePath: "readme.txt",
          sizeBytes: 2048,
          downloadedBytes: 2048,
          selected: true,
          state: "clean",
          precheckStatus: "green",
          precheckAlerts: [],
          dependencyHint: null,
          stage1: null,
          sandbox: null,
          effectiveStatus: "green",
        },
        {
          fileId: 1,
          displayName: "steam_api64.dll",
          sanitizedRelativePath: "steam_api64.dll",
          sizeBytes: 2048,
          downloadedBytes: 2048,
          selected: true,
          state: "threat",
          precheckStatus: "yellow",
          precheckAlerts: [],
          dependencyHint: "Динамическая библиотека (.dll)",
          stage1: null,
          sandbox: null,
          effectiveStatus: "red",
        },
      ],
      releasedTo: null,
      errorMessage: null,
      category: "Игры",
      tags: [],
      trackers: [],
      peers: [],
      speedHistory: [],
    };

    vi.mocked(api.listSessions).mockResolvedValue({
      sessions: [pausedSnap],
      activeSessionId: "sess-1",
      globalDownloadBps: 0,
      altSpeedEnabled: false,
      effectiveLimitKbps: 0,
      categories: ["Игры", "Фильмы", "Софт", "Документы"],
    });
    vi.mocked(api.resolveThreatDecision).mockResolvedValue({
      ...pausedSnap,
      phase: "awaitingRelease",
      threatPrompt: null,
    });

    render(<App />);
    expect(
      await screen.findByText(/Win\.Trojan\.Agent/i)
    ).toBeInTheDocument();
    expect(
      screen.getByText(/удаление может нарушить запуск программы/i)
    ).toBeInTheDocument();

    const excludeBtn = screen.getByRole("button", {
      name: /Исключить только этот файл и продолжить/i,
    });
    fireEvent.click(excludeBtn);

    await waitFor(() => {
      expect(api.resolveThreatDecision).toHaveBeenCalledWith(
        "excludeFileAndContinue",
        "sess-1"
      );
    });
  });

  it("requires explicit user confirmation before releasing Yellow suspicious files", async () => {
    const readySnap: DownloadSessionSnapshot = {
      sessionId: "sess-2",
      torrentName: "Indie_Tool",
      infoHash: "b".repeat(40),
      phase: "awaitingRelease",
      downloadSpeedBps: 0,
      downloadedBytes: 5000,
      totalSelectedBytes: 5000,
      activeFileId: null,
      threatPrompt: null,
      files: [
        {
          fileId: 0,
          displayName: "manual.pdf",
          sanitizedRelativePath: "manual.pdf",
          sizeBytes: 2000,
          downloadedBytes: 2000,
          selected: true,
          state: "clean",
          precheckStatus: "green",
          precheckAlerts: [],
          dependencyHint: null,
          stage1: null,
          sandbox: null,
          effectiveStatus: "green",
        },
        {
          fileId: 1,
          displayName: "launcher.exe",
          sanitizedRelativePath: "launcher.exe",
          sizeBytes: 3000,
          downloadedBytes: 3000,
          selected: true,
          state: "suspicious",
          precheckStatus: "yellow",
          precheckAlerts: [],
          dependencyHint: null,
          stage1: null,
          sandbox: null,
          effectiveStatus: "yellow",
        },
      ],
      releasedTo: null,
      errorMessage: null,
      category: "Софт",
      tags: [],
      trackers: [],
      peers: [],
      speedHistory: [],
    };

    vi.mocked(api.listSessions).mockResolvedValue({
      sessions: [readySnap],
      activeSessionId: "sess-2",
      globalDownloadBps: 0,
      altSpeedEnabled: false,
      effectiveLimitKbps: 0,
      categories: ["Игры", "Фильмы", "Софт", "Документы"],
    });
    vi.mocked(api.releaseVerifiedFiles).mockResolvedValue({
      targetDirectory: "/home/user/Downloads/Indie_Tool",
      releasedFiles: ["/home/user/Downloads/Indie_Tool/manual.pdf"],
      skippedFiles: ["launcher.exe"],
      quarantinePurged: true,
    });

    render(<App />);

    const releaseTab = await screen.findByRole("tab", {
      name: /Выдача в «Загрузки»/i,
    });
    fireEvent.click(releaseTab);

    const releaseBtn = await screen.findByRole("button", {
      name: /Перенести проверенные файлы в «Загрузки»/i,
    });
    fireEvent.click(releaseBtn);

    await waitFor(() => {
      expect(api.releaseVerifiedFiles).toHaveBeenCalledWith([], "sess-2");
    });
  });

  it("supports multi-torrent inspector tabs (Trackers & Peers) and alt-speed toggle", async () => {
    const activeSnap: DownloadSessionSnapshot = {
      sessionId: "sess-3",
      torrentName: "ArchLinux_ISO",
      infoHash: "e".repeat(40),
      phase: "downloading",
      downloadSpeedBps: 2_048_000,
      downloadedBytes: 512_000,
      totalSelectedBytes: 1_024_000,
      activeFileId: 0,
      threatPrompt: null,
      files: [],
      releasedTo: null,
      errorMessage: null,
      category: "Софт",
      tags: ["iso"],
      trackers: [
        {
          url: "udp://tracker.opentrackr.org:1337/announce",
          tier: 0,
          status: "Активен",
          message: "Из метаданных раздачи",
        },
      ],
      peers: [
        {
          address: "198.51.100.12:51413",
          client: "qBittorrent 5.0",
          state: "live",
          connKind: "Tcp",
          downloadedBytes: 512_000,
        },
      ],
      peersConnected: 1,
      peersTotal: 1,
      speedHistory: [],
    };

    vi.mocked(api.listSessions).mockResolvedValue({
      sessions: [activeSnap],
      activeSessionId: "sess-3",
      globalDownloadBps: 2_048_000,
      altSpeedEnabled: false,
      effectiveLimitKbps: 0,
      categories: ["Игры", "Фильмы", "Софт", "Документы"],
    });
    vi.mocked(api.toggleAltSpeed).mockResolvedValue({
      ...mockSettings,
      altSpeedEnabled: true,
    });

    render(<App />);

    expect(await screen.findByText("ArchLinux_ISO")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: /Трекеры \(1\)/i }));
    expect(
      await screen.findByText(/tracker\.opentrackr\.org:1337/i)
    ).toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: /Пиры \(1\/1\)/i }));
    expect(await screen.findByText("198.51.100.12:51413")).toBeInTheDocument();
    expect(screen.getByText("qBittorrent 5.0")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: /Лимит: ∞/i }));
    await waitFor(() => {
      expect(api.toggleAltSpeed).toHaveBeenCalledTimes(1);
    });
  });

  it("opens Isolated Environment Monitor from top bar stage pills and filters stage logs", async () => {
    vi.mocked(api.getMonitorSnapshot).mockResolvedValue({
      logs: [
        {
          id: 1,
          timestamp: "2026-12-17T06:00:00.000Z",
          stage: "stage1",
          substage: "clamav",
          level: "ok",
          sessionId: "s1",
          fileName: "app.exe",
          message: "ClamAV: угроз не обнаружено",
        },
        {
          id: 2,
          timestamp: "2026-12-17T06:00:01.000Z",
          stage: "stage2",
          substage: "bwrap:net",
          level: "warn",
          sessionId: "s1",
          fileName: "app.exe",
          message: "Заблокирована сеть (--unshare-net): connect(AF_INET)",
        },
      ],
      sandbox: {
        running: false,
        sessionId: "s1",
        fileId: 0,
        fileName: "app.exe",
        backend: "Linux bubblewrap (bwrap) + Wine",
        runnerCommand: 'wine "/work/sample_app.exe"',
        isolationFlags: ["--unshare-all", "--unshare-net", "--ro-bind /work"],
        startedAt: "2026-12-17T06:00:00.000Z",
        durationMs: 420,
        exitCode: 0,
        timedOut: false,
        status: "yellow",
        spawnedProcesses: ["wine /work/sample_app.exe"],
        fileChanges: [
          {
            path: "~/.config/autostart/evil.desktop",
            changeKind: "created",
            persistenceSuspect: true,
          },
        ],
        networkAttempts: ["connect(AF_INET) ENETUNREACH"],
        riskFlags: ["Зафиксированы попытки сетевой активности"],
      },
    });

    render(<App />);

    // Click Stage 2 pill directly in the top bar
    const stage2Pill = await screen.findByRole("button", {
      name: /Этап 2 · Песочница bwrap/i,
    });
    fireEvent.click(stage2Pill);

    expect(
      await screen.findByText(/Монитор изолированной среды и этапов/i)
    ).toBeInTheDocument();
    expect(screen.getByText("wine /work/sample_app.exe")).toBeInTheDocument();
    expect(
      screen.getByText(/~\/\.config\/autostart\/evil\.desktop/i)
    ).toBeInTheDocument();
    expect(
      screen.getAllByText(/Заблокирована сеть \(--unshare-net\)/i).length
    ).toBeGreaterThanOrEqual(2);
    // Filtered to stage2 -> stage1 ClamAV log should not be shown until switching to Stage 1
    expect(screen.queryByText(/ClamAV: угроз не обнаружено/i)).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole("tab", { name: /Этап 1: Карантин\/Скан/i }));
    expect(
      await screen.findByText(/ClamAV: угроз не обнаружено/i)
    ).toBeInTheDocument();
  });
});
