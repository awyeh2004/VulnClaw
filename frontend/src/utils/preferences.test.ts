import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  DEFAULT_UI_PREFERENCES,
  loadUiPreferences,
  saveUiPreferences,
  subscribeUiPreferences,
  UI_PREFERENCES_EVENT,
  type UiPreferences,
} from "./preferences";

describe("preferences storage helpers", () => {
  let store: Map<string, string>;
  let listeners: Map<string, Set<(event: Event) => void>>;

  beforeEach(() => {
    store = new Map();
    listeners = new Map();

    const mockWindow = {
      localStorage: {
        getItem: (key: string) => store.get(key) ?? null,
        setItem: (key: string, value: string) => {
          store.set(key, value);
        },
      },
      addEventListener: (type: string, fn: (event: Event) => void) => {
        const set = listeners.get(type) ?? new Set();
        set.add(fn);
        listeners.set(type, set);
      },
      removeEventListener: (type: string, fn: (event: Event) => void) => {
        listeners.get(type)?.delete(fn);
      },
      dispatchEvent: (event: Event) => {
        for (const fn of listeners.get(event.type) ?? []) {
          fn(event);
        }
        return true;
      },
    };

    vi.stubGlobal("window", mockWindow);
    if (typeof globalThis.CustomEvent === "undefined") {
      class PolyfillCustomEvent<T> extends Event {
        detail: T;
        constructor(type: string, init?: { detail?: T }) {
          super(type);
          this.detail = init?.detail as T;
        }
      }
      vi.stubGlobal("CustomEvent", PolyfillCustomEvent);
    }
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("falls back to defaults for missing or malformed storage", () => {
    expect(loadUiPreferences()).toEqual(DEFAULT_UI_PREFERENCES);
    store.set("vulnclaw.ui.preferences", "{invalid json");
    expect(loadUiPreferences()).toEqual(DEFAULT_UI_PREFERENCES);
  });

  it("normalizes partial values and notifies subscribers on save/unsubscribe", () => {
    store.set(
      "vulnclaw.ui.preferences",
      JSON.stringify({
        language: "zh-CN",
        defaultCheckMode: "invalid-mode",
        reportFormat: "html",
        showTechnicalLogs: 1,
        defaultBoundary: {
          onlyPort: "443",
          allowActions: ["recon", 123],
        },
      }),
    );

    const loaded = loadUiPreferences();
    expect(loaded.language).toBe("zh-CN");
    expect(loaded.defaultCheckMode).toBe("standard");
    expect(loaded.reportFormat).toBe("html");
    expect(loaded.showTechnicalLogs).toBe(true);
    expect(loaded.defaultBoundary.onlyPort).toBe("443");
    expect(loaded.defaultBoundary.allowActions).toEqual(["recon", "123"]);

    const received: UiPreferences[] = [];
    const unsubscribe = subscribeUiPreferences((prefs) => received.push(prefs));

    const next: UiPreferences = {
      ...DEFAULT_UI_PREFERENCES,
      language: "zh-CN",
      defaultCheckMode: "deep",
    };
    saveUiPreferences(next);
    expect(received).toEqual([next]);

    unsubscribe();
    expect(listeners.get(UI_PREFERENCES_EVENT)?.size ?? 0).toBe(0);
  });
});
