-- Row level security for invoices; comments only for their author.
alter table public.invoices enable row level security;
create policy "invoices of the customer" on public.invoices
  for select using (auth.uid() = customer_id);

drop policy "comments are readable" on public.comments;
create policy "comments of the author" on public.comments
  for select using (auth.uid() = author_id);
