-- Keeps the search index fresh with Supabase Cron (pg_cron).
create extension if not exists pg_cron;

select cron.schedule(
  'refresh-search-index',
  '*/15 * * * *',
  $$ select refresh_search_index(); $$
);
