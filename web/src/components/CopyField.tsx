import { useState } from 'react';
import { t } from '../i18n';

type Props = {
  value: string;
  label?: string;
  mono?: boolean;
};

export default function CopyField({ value, label, mono = true }: Props) {
  const [copied, setCopied] = useState(false);

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className="copy-field">
      {label && <span className="label">{label}</span>}
      <div className="copy-row">
        <code className={mono ? 'mono selectable' : 'selectable'}>{value}</code>
        <button className="ghost small" onClick={() => void copy()}>
          {copied ? t('app.copied') : t('app.copy')}
        </button>
      </div>
    </div>
  );
}
