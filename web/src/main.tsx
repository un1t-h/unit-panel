import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import App from './app';
import { initTheme } from './theme';
import './styles.css';

initTheme();

const root = document.getElementById('root');
if (!root) throw new Error('не найден корневой элемент #root');

createRoot(root).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
