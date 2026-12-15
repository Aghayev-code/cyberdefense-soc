"""Automatic workspace isolation for every ORM query.

When a request is made by a signed-in user, `session.info["workspace_id"]` holds their workspace.
Every SELECT, UPDATE and DELETE that touches a `WorkspaceScoped` table then gets
`workspace_id = <that workspace>` added (including relationship loads), and every new scoped row is
stamped with it before flush. Sessions without a workspace (CLI, bootstrap, tests that do not set
one) are unfiltered and new rows go to the team workspace.
"""
from sqlalchemy import event
from sqlalchemy.orm import ORMExecuteState, Session, with_loader_criteria

from app.models.workspace import TEAM_WORKSPACE_ID, WorkspaceScoped

WORKSPACE_KEY = "workspace_id"


def set_workspace(session: Session, workspace_id: int | None) -> None:
    session.info[WORKSPACE_KEY] = workspace_id or TEAM_WORKSPACE_ID


@event.listens_for(Session, "do_orm_execute")
def _scope_queries(state: ORMExecuteState) -> None:
    ws = state.session.info.get(WORKSPACE_KEY)
    if ws is None:
        return
    if not (state.is_select or state.is_update or state.is_delete):
        return
    # Relationship and column loads inherit the criteria from the parent query (propagate_to_loaders).
    if state.is_column_load or state.is_relationship_load:
        return
    state.statement = state.statement.options(
        with_loader_criteria(WorkspaceScoped, lambda cls: cls.workspace_id == ws, include_aliases=True)
    )


@event.listens_for(Session, "before_flush")
def _stamp_new_rows(session: Session, flush_context, instances) -> None:
    ws = session.info.get(WORKSPACE_KEY) or TEAM_WORKSPACE_ID
    for obj in session.new:
        if isinstance(obj, WorkspaceScoped) and getattr(obj, "workspace_id", None) is None:
            obj.workspace_id = ws


def same_workspace(session: Session, column):
    """Criterion limiting a user-id style column (e.g. User.workspace_id) to the session's workspace."""
    from sqlalchemy import true

    ws = session.info.get(WORKSPACE_KEY)
    return true() if ws is None else column == ws
