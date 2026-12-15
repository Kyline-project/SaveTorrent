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
  const actual = await vi.importActual<typeof import("../api/tauri")>("../api/tauri");
  return {
    ...actual,
    api: {
      getEnvDiagnostics: vi.fn(),
      getSettings: vi.fn(),
      updateSettings: vi.fn(),
      precheckTorrentFile: vi.fn(),
      precheckTorrentBytes: vi.fn(),
      precheckMagnet: vi.fn(),
      startQuarantineDownload: vi.fn(),
      getSessionSnapshot: vi.fn(),
      setDownloadPaused: vi.fn(),
      resolveThreatDecision: vi.fn(),
      emergencyAbortAndPurge: vi.fn(),
      runFileInSandbox: vi.fn(),
      releaseVerifiedFiles: vi.fn(),
      exportReport: vi.fn(),
      onSessionSnapshot: vi.fn(() => Promise.resolve(() => {})),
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
    vi.mocked(api.getSettings).mockResolvedValue(mockSettings);
    vi.mocked(api.getEnvDiagnostics).mockResolvedValue(mockDiagnostics);
    vi.mocked(api.getSessionSnapshot).mockResolvedValue(null);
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
      target: { value: "magnet:?xt=urn:btih:ffffffffffffffffffffffffffffffffffffffff" },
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
    };

    vi.mocked(api.getSessionSnapshot).mockResolvedValue(pausedSnap);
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
        "excludeFileAndContinue"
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
    };

    vi.mocked(api.getSessionSnapshot).mockResolvedValue(readySnap);
    vi.mocked(api.releaseVerifiedFiles).mockResolvedValue({
      targetDirectory: "/home/user/Downloads/Indie_Tool",
      releasedFiles: ["/home/user/Downloads/Indie_Tool/manual.pdf"],
      skippedFiles: ["launcher.exe"],
      quarantinePurged: true,
    });

    render(<App />);

    // Navigate to Release tab and click release WITHOUT checking Yellow file -> passes []
    const releaseTab = await screen.findByRole("button", {
      name: /Выдача в «Загрузки»/i,
    });
    fireEvent.click(releaseTab);

    const releaseBtn = await screen.findByRole("button", {
      name: /Перенести проверенные файлы в «Загрузки»/i,
    });
    fireEvent.click(releaseBtn);

    await waitFor(() => {
      expect(api.releaseVerifiedFiles).toHaveBeenCalledWith([]);
    });
  });
});
