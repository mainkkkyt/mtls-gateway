import { describe, expect, it } from 'vitest';

import { classifyStatement } from './statement-classifier';

const read = [
  'select 1',
  "select * from orders where id = 1",
  'with recent as (select * from orders) select count(*) from recent',
  'select now(), current_user',
  'show server_version',
  'begin',
  'start transaction read only',
  'commit',
  'rollback',
  'savepoint a',
  "set application_name = 'psql'",
  'set statement_timeout = 5000',
  'reset all',
  'explain select * from orders',
  'explain (analyze) select * from orders',
  'explain update orders set a = 1',
  'prepare p as update orders set a = 1',
  'deallocate all',
  'discard all',
  'declare c cursor for select 1',
  'fetch 10 from c',
  'close c',
  'listen ch',
  'copy (select * from orders) to stdout',
  '',
  ' ; ',
  'select 1; select 2',
];

const write = [
  "update orders set status = 'x' where id = 1",
  'insert into orders values (1)',
  'delete from orders',
  'merge into t using s on t.id = s.id when matched then delete',
  'with x as (delete from orders returning *) select * from x',
  'with x as (update orders set a = 1 returning *) select * from x',
  'select 1; delete from orders',
  'select * into backup from orders',
  'select * from orders for update',
  'select * from orders for share',
  'explain analyze update orders set a = 1',
  'explain (analyze, verbose) delete from orders',
  'execute p',
  'create table t (a int)',
  'create index i on t (a)',
  'drop table t',
  'alter table t add column b int',
  'truncate t',
  'create function f() returns int language sql as $$ select 1 $$',
  'create or replace function f() returns int language sql as $$ select 1 $$',
  'alter function f() rename to g',
  'drop function f()',
  'do $$ begin delete from orders; end $$',
  'call do_something()',
  'copy orders from stdin',
  "copy orders to '/tmp/x'",
  "copy orders to program 'cat'",
  'lock table orders',
  'vacuum orders',
  'grant select on orders to bob',
  'set role postgres',
  'set session authorization postgres',
  'prepare transaction \'x\'',
  'commit prepared \'x\'',
  "select nextval('s')",
  "select setval('s', 1)",
  'select pg_terminate_backend(123)',
  "select lo_import('/etc/passwd')",
  "select set_config('a', 'b', false)",
  'declare c cursor for delete from orders returning *',
  'this is not sql',
  'selec 1',
  'select 1; this is not sql',
];

describe('classifyStatement', () => {
  it.each(read)('allows without approval: %s', async (sql) => {
    const c = await classifyStatement(sql);
    expect(c, c.reason).toMatchObject({ kind: 'read' });
  });

  it.each(write)('requires approval: %s', async (sql) => {
    const c = await classifyStatement(sql);
    expect(c, c.reason).toMatchObject({ kind: 'write' });
  });

  it('treats oversized statements as writes', async () => {
    const c = await classifyStatement(`select ${'1,'.repeat(600_000)}1`);
    expect(c.kind).toBe('write');
  });

  it('gives a reason', async () => {
    expect((await classifyStatement('update t set a = 1')).reason).toBe('UpdateStmt');
    expect((await classifyStatement('select 1')).reason).toBe('SelectStmt');
  });
});
