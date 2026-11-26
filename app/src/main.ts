import { mount } from 'svelte';
import './styles.css';
import App from './App.svelte';

async function start() {
  // Browser-Vorschau ohne Tauri-Backend: `VITE_MOCK=1 npm run dev`
  if (import.meta.env.VITE_MOCK === '1') {
    const { installMock } = await import('./lib/mock');
    installMock();
  }
  mount(App, { target: document.getElementById('app')! });
}

start();
