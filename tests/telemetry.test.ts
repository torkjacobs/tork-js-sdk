import { describe, it, expect } from 'vitest';
import { Tork } from '../src/index';

describe('agent telemetry fields on govern()', () => {
  it('fills session_id from the client instance when no field is set', () => {
    const tork = new Tork();
    const r = tork.govern('hello');
    expect(r.sessionContext?.session_id).toMatch(/^sess_[0-9a-f]{32}$/);
    expect(r.receipt.sessionContext).toEqual(r.sessionContext);
    expect(r.sessionContext).toEqual({ session_id: r.sessionContext!.session_id });
    expect(r.sessionContext).not.toHaveProperty('agent_id');
    expect(r.sessionContext).not.toHaveProperty('session_turn');
  });

  it('passes all four fields through to the result and the receipt', () => {
    const ctx = { agent_id: 'a-1', agent_role: 'planner', session_id: 's-9', session_turn: 3 };
    const r = new Tork().govern('hello', ctx);
    expect(r.sessionContext).toEqual(ctx);
    expect(r.receipt.sessionContext).toEqual(ctx);
  });

  it('includes only the fields that were set, plus the instance session_id', () => {
    const r = new Tork().govern('hello', { agent_role: 'judge' });
    expect(r.sessionContext).toEqual({
      agent_role: 'judge',
      session_id: r.sessionContext!.session_id,
    });
    expect(r.sessionContext?.session_id).toMatch(/^sess_[0-9a-f]{32}$/);
  });

  it('keeps session_turn 0 and an empty agent_id (falsy but set)', () => {
    const turnOnly = new Tork().govern('hi', { session_turn: 0 }).sessionContext;
    expect(turnOnly).toEqual({ session_turn: 0, session_id: turnOnly!.session_id });

    const emptyAgent = new Tork().govern('hi', { agent_id: '', session_turn: 2 }).sessionContext;
    expect(emptyAgent).toEqual({
      agent_id: '',
      session_turn: 2,
      session_id: emptyAgent!.session_id,
    });
  });

  it('does not change the governance decision', () => {
    const t = new Tork();
    const a = t.govern('SSN 123-45-6789');
    const b = t.govern('SSN 123-45-6789', { agent_id: 'x', session_turn: 1 });
    expect(b.action).toBe(a.action);
    expect(b.output).toBe(a.output);
  });
});

describe('default session id', () => {
  it('two calls on one instance share one id', () => {
    const tork = new Tork();
    const a = tork.govern('first');
    const b = tork.govern('second');
    expect(a.sessionContext?.session_id).toBeTruthy();
    expect(b.sessionContext?.session_id).toBe(a.sessionContext?.session_id);
    expect(a.receipt.sessionContext?.session_id).toBe(a.sessionContext?.session_id);
    expect(b.receipt.sessionContext?.session_id).toBe(a.sessionContext?.session_id);
  });

  it('two instances differ', () => {
    const a = new Tork().govern('hello');
    const b = new Tork().govern('hello');
    expect(a.sessionContext?.session_id).toBeTruthy();
    expect(b.sessionContext?.session_id).toBeTruthy();
    expect(a.sessionContext?.session_id).not.toBe(b.sessionContext?.session_id);
  });

  it('an explicit session_id wins', () => {
    const tork = new Tork();
    const generated = tork.govern('hello').sessionContext?.session_id;
    const explicit = tork.govern('hello', { session_id: 'caller-session' });
    expect(explicit.sessionContext?.session_id).toBe('caller-session');
    expect(explicit.receipt.sessionContext?.session_id).toBe('caller-session');
    expect(explicit.sessionContext?.session_id).not.toBe(generated);

    const again = tork.govern('hello');
    expect(again.sessionContext?.session_id).toBe(generated);
  });

  it('scanToolResult uses the same instance id, and an explicit id wins', () => {
    const tork = new Tork();
    const governed = tork.govern('hello');
    const scan = tork.scanToolResult({ toolName: 'lookup', payload: 'clean' });
    expect(scan.sessionContext?.session_id).toBe(governed.sessionContext?.session_id);
    expect(scan.receipt.sessionContext?.session_id).toBe(governed.sessionContext?.session_id);

    const explicit = tork.scanToolResult(
      { toolName: 'lookup', payload: 'clean' },
      { session_id: 'scan-session' }
    );
    expect(explicit.sessionContext?.session_id).toBe('scan-session');
    expect(explicit.receipt.sessionContext?.session_id).toBe('scan-session');
  });
});
