import { useState } from 'react';
import { t } from '../i18n';
import { copyText } from '../clipboard';

type Props = {
  value: string;
  label?: string;
  mono?: boolean;
};

export default function CopyField({ value, label, mono = true }: Props) {
  const [copied, setCopied] = useState(false);

  const copy = async () => {
    const ok = await copyText(value);
    if (ok) {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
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
