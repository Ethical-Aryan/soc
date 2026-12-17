import { create } from 'zustand';
import type { BackendUser } from '@/api/client';

export interface ToastMessage {
  id: string;
  tone: 'emerald' | 'amber' | 'critical' | 'neutral';
  title: string;
  detail?: string;
}

interface VaultState {
  isAuthenticated: boolean;
  apiToken: string | null;
  apiUser: BackendUser | null;

  globalSearch: string;
  compactDensity: boolean;
  refreshTick: number;
  toasts: ToastMessage[];

  loginLive: (token: string, user: BackendUser) => void;
  logout: () => void;
  setGlobalSearch: (query: string) => void;
  toggleDensity: () => void;
  triggerRefresh: () => void;
  pushToast: (toast: Omit<ToastMessage, 'id'>) => void;
  dismissToast: (id: string) => void;
}

export const useVaultStore = create<VaultState>((set) => ({
  isAuthenticated: false,
  apiToken: null,
  apiUser: null,

  globalSearch: '',
  compactDensity: false,
  refreshTick: 0,
  toasts: [],

  loginLive: (token, user) =>
    set({
      isAuthenticated: true,
      apiToken: token,
      apiUser: user,
    }),

  logout: () =>
    set({
      isAuthenticated: false,
      apiToken: null,
      apiUser: null,
      globalSearch: '',
    }),

  setGlobalSearch: (query) => set({ globalSearch: query }),
  toggleDensity: () => set((s) => ({ compactDensity: !s.compactDensity })),
  triggerRefresh: () => set((s) => ({ refreshTick: s.refreshTick + 1 })),

  pushToast: (toast) => {
    const id = `toast-${Date.now()}-${Math.random().toString(16).slice(2, 6)}`;
    set((s) => ({ toasts: [...s.toasts.slice(-2), { ...toast, id }] }));
    if (typeof window !== 'undefined') {
      window.setTimeout(() => {
        set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) }));
      }, 4000);
    }
  },

  dismissToast: (id) =>
    set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) })),
}));
