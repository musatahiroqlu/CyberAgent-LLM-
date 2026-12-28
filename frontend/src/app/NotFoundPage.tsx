import { useLocation } from 'react-router-dom';
import { ButtonLink, EmptyState } from '../components/ui';

export function NotFoundPage() {
  const { pathname } = useLocation();
  return (
    <EmptyState
      code="ERR 404 // ROUTE NOT FOUND"
      title={<span className="font-mono">{pathname}</span>}
      description="There is no page at this address. Use the sidebar or press Ctrl+K to jump somewhere."
      action={
        <ButtonLink to="/" variant="primary">
          Back to dashboard
        </ButtonLink>
      }
      className="mt-10"
    />
  );
}
