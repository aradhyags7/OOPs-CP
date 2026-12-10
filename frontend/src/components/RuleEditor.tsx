import { useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { Plus, X } from 'lucide-react';
import type { RuleInput } from '../types';

const conditionKinds = {
  'IP SRC': { label: 'Source IPv4 / CIDR', initial: '10.0.0.0/16', choices: [] },
  'IP DST': { label: 'Destination IPv4 / CIDR', initial: '192.0.2.0/24', choices: [] },
  'PORT SRC': { label: 'Source port / range', initial: '1024-65535', choices: [] },
  'PORT DST': { label: 'Destination port / range', initial: '443', choices: [] },
  PROTO: { label: 'Protocol', initial: 'TCP', choices: ['TCP', 'UDP', 'ICMP', 'ANY'] },
  DIR: { label: 'Direction', initial: 'INBOUND', choices: ['INBOUND', 'OUTBOUND', 'ANY'] },
};

type ConditionKind = keyof typeof conditionKinds;
type Mode = 'add' | 'edit' | 'duplicate';
type RuleForm = RuleInput & { id: number };

interface RuleEditorProps {
  mode: Mode;
  initial: RuleForm;
  onDismiss: () => void;
  onSave: (rule: RuleForm) => Promise<void>;
}

function splitSpecification(specification: string) {
  const firstSpace = specification.indexOf(' ');
  const prefix = specification.slice(0, firstSpace);
  const split = prefix === 'IP' || prefix === 'PORT' ? specification.indexOf(' ', firstSpace + 1) : firstSpace;
  return {
    kind: specification.slice(0, split) as ConditionKind,
    value: specification.slice(split + 1),
  };
}

export function RuleEditor({ mode, initial, onDismiss, onSave }: RuleEditorProps) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [form, setForm] = useState(initial);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    const element = dialog.current;
    element?.showModal();
    return () => element?.close();
  }, []);

  function changeCondition(index: number, specification: string) {
    setForm({ ...form, conditions: form.conditions.map((value, i) => i === index ? specification : value) });
  }

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError('');
    if (!form.name.trim() || form.conditions.length === 0) {
      setError('Enter a rule name and add at least one condition.');
      return;
    }
    setBusy(true);
    try {
      await onSave({ ...form, name: form.name.trim() });
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Could not save the rule.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <dialog ref={dialog} aria-labelledby="rule-editor-title" onCancel={event => {
      event.preventDefault();
      if (!busy) onDismiss();
    }} className="panel m-auto max-h-[calc(100%-2rem)] w-[calc(100%-2rem)] max-w-xl overflow-y-auto p-0 text-text-primary shadow-xl backdrop:bg-slate-950/35">
      <div className="flex items-center justify-between gap-4 border-b border-border-subtle px-5 py-4 sm:px-6">
        <h3 id="rule-editor-title" className="text-base font-semibold">
          {mode === 'add' ? 'Add rule' : mode === 'duplicate' ? 'Duplicate rule' : 'Edit rule #' + initial.id}
        </h3>
        <button type="button" aria-label="Close rule editor" onClick={onDismiss} disabled={busy} className="rounded-md p-1.5 text-text-secondary hover:bg-slate-100">
          <X className="h-4 w-4" />
        </button>
      </div>
      <form onSubmit={save} className="p-5 sm:p-6">
        <fieldset className="space-y-4" disabled={busy}>
          <label className="block text-xs font-medium text-text-secondary">
            Rule name
            <input className="console-field" required maxLength={100} value={form.name}
              onChange={event => setForm({ ...form, name: event.target.value })} />
          </label>
          <div className="grid grid-cols-3 gap-2 sm:gap-3">
            <label className="block text-xs font-medium text-text-secondary">
              ID
              <input className="console-field font-mono" type="number" required min="1" max="2147483647"
                disabled={mode === 'edit'} value={Number.isNaN(form.id) ? '' : form.id}
                onChange={event => setForm({ ...form, id: event.target.valueAsNumber })} />
            </label>
            <label className="block text-xs font-medium text-text-secondary">
              Priority
              <input className="console-field font-mono" type="number" required min="-2147483648" max="2147483647"
                value={Number.isNaN(form.priority) ? '' : form.priority}
                onChange={event => setForm({ ...form, priority: event.target.valueAsNumber })} />
            </label>
            <label className="block text-xs font-medium text-text-secondary">
              Action
              <select className="console-field" value={form.action}
                onChange={event => setForm({ ...form, action: event.target.value as RuleInput['action'] })}>
                <option>ALLOW</option><option>BLOCK</option><option>REJECT</option><option>LOG</option>
              </select>
            </label>
          </div>
          <div className="space-y-2 border-y border-border-subtle py-4">
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <div>
                <h4 className="text-sm font-semibold">Match conditions</h4>
                <p className="mt-0.5 text-xs text-text-secondary">Every condition must match.</p>
              </div>
              <button type="button" className="console-secondary !min-h-8 !px-2.5 !py-1 !text-xs"
                onClick={() => setForm({ ...form, conditions: [...form.conditions, 'PROTO TCP'] })}>
                <Plus className="h-3.5 w-3.5" /> Add condition
              </button>
            </div>
            {form.conditions.map((specification, index) => {
              const { kind, value } = splitSpecification(specification);
              const { choices, initial: example } = conditionKinds[kind];
              return (
                <div key={index} className="grid grid-cols-[minmax(0,1fr)_minmax(0,0.9fr)_auto] items-center gap-2">
                  <select className="console-field !mt-0 !text-xs" aria-label={'Condition ' + (index + 1) + ' type'} value={kind}
                    onChange={event => {
                      const nextKind = event.target.value as ConditionKind;
                      changeCondition(index, nextKind + ' ' + conditionKinds[nextKind].initial);
                    }}>
                    {Object.entries(conditionKinds).map(([key, option]) => <option key={key} value={key}>{option.label}</option>)}
                  </select>
                  {choices.length > 0 ? (
                    <select className="console-field !mt-0 font-mono !text-xs" aria-label={'Condition ' + (index + 1) + ' value'}
                      value={value} onChange={event => changeCondition(index, kind + ' ' + event.target.value)}>
                      {choices.map(choice => <option key={choice}>{choice}</option>)}
                    </select>
                  ) : (
                    <input required className="console-field !mt-0 font-mono !text-xs" aria-label={'Condition ' + (index + 1) + ' value'}
                      placeholder={example} value={value} spellCheck={false} maxLength={48}
                      onChange={event => changeCondition(index, kind + ' ' + event.target.value)} />
                  )}
                  <button type="button" aria-label={'Remove condition ' + (index + 1)} className="rounded-md p-1.5 text-text-secondary hover:bg-block-bg hover:text-block-text"
                    onClick={() => setForm({ ...form, conditions: form.conditions.filter((_, i) => i !== index) })}>
                    <X className="h-4 w-4" />
                  </button>
                </div>
              );
            })}
          </div>
          {error && <p role="alert" className="rounded-md bg-block-bg p-2.5 text-xs text-block-text">{error}</p>}
          <div className="flex justify-end gap-2.5">
            <button type="button" className="console-secondary" onClick={onDismiss}>Cancel</button>
            <button type="submit" className="console-primary">{busy ? 'Saving…' : 'Save rule'}</button>
          </div>
        </fieldset>
      </form>
    </dialog>
  );
}
