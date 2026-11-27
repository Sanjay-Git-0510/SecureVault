import { Link } from 'react-router-dom'
import { CircleSlash } from 'lucide-react'
import { Card, EmptyState } from '../components/ui'

export default function NotFoundPage() {
  return (
    <Card>
      <EmptyState
        icon={CircleSlash}
        title="Page not found"
        description="That page does not exist in SecureVault."
        action={
          <Link to="/" className="btn btn-primary">
            Go to dashboard
          </Link>
        }
      />
    </Card>
  )
}
