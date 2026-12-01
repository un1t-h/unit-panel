import { Component, type ReactNode } from 'react';
import { t } from '../i18n';

type Props = { children: ReactNode };
type State = { error: Error | null };

export default class ErrorBoundary extends Component<Props, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  componentDidCatch(error: Error) {
    console.error('page render failed', error);
  }

  render() {
    if (this.state.error) {
      return (
        <div className="card">
          <h2>{t('app.crash_title')}</h2>
          <p className="muted">{t('app.crash_hint')}</p>
          <pre className="logs">{this.state.error.message}</pre>
          <button className="primary" onClick={() => window.location.reload()}>
            {t('app.reload')}
          </button>
        </div>
      );
    }
    return this.props.children;
  }
}
