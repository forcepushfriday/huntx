import { Link, useParams } from "react-router-dom";

/** A clickable reference to one captured exchange. Jumps to the Traffic tab and
 *  opens that exchange (?id=). The one way evidence points at traffic, used by
 *  the stack view and by finding evidence alike. */
export function TrafficLink({ id }: { id: number }) {
  const { project } = useParams();
  return (
    <Link className="traffic-link" to={`/p/${project}/traffic?id=${id}`}>
      #{id}
    </Link>
  );
}
