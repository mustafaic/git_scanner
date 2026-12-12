"""Transactional, panel-only removal. Source systems and shared image names stay intact."""
from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from core.access import KIND_REPO, delete_resource_owners
from core.models import (
    ComponentSnapshot, Finding, FindingEvent, FindingSource, GithubConnectionRepo, Image,
    ImageFinding, ImageFindingEvent, ImageInstance, Job, ManifestDependency, RepoCredential,
    RepoImageRef, RepoOnboardingRequest, RepoRef, Repository, ScanRun, ScanTrigger,
    SecretFinding, SecretFindingEvent,
)


def remove_repo(db: Session, repo: Repository) -> dict | None:
    rid = repo.github_repo_id
    # Lock queued work too so it cannot be claimed between the check and deletion.
    jobs = db.scalars(select(Job.status).where(Job.repo_id == rid, Job.status.in_(("pending", "running")))
                      .with_for_update()).all()
    if "running" in jobs:
        return None
    # Keep the connection's catalogue entry deselected. A fresh entry could be auto-selected.
    db.execute(update(GithubConnectionRepo).where(GithubConnectionRepo.github_repo_id == rid).values(selected=False))
    db.execute(delete(RepoCredential).where(RepoCredential.github_repo_id == rid))
    db.execute(delete(RepoOnboardingRequest).where(RepoOnboardingRequest.resolved_github_repo_id == rid))
    ids = select(Finding.id).where(Finding.repo_id == rid)
    db.execute(delete(FindingEvent).where(FindingEvent.finding_id.in_(ids)))
    db.execute(delete(FindingSource).where(FindingSource.finding_id.in_(ids)))
    secrets = select(SecretFinding.id).where(SecretFinding.repo_id == rid)
    db.execute(delete(SecretFindingEvent).where(SecretFindingEvent.secret_finding_id.in_(secrets)))
    for model in (Finding, SecretFinding, ComponentSnapshot, ManifestDependency, RepoRef, RepoImageRef,
                  ScanRun, ScanTrigger, Job):
        db.execute(delete(model).where(model.repo_id == rid))
    detail = {"full_name": repo.full_name, "owners_removed": delete_resource_owners(db, KIND_REPO, rid)}
    db.delete(repo)  # repo_contributors cascades via the foreign key.
    return detail


def remove_image(db: Session, image: Image) -> dict:
    digest = image.digest
    ids = select(ImageFinding.id).where(ImageFinding.image_digest == digest)
    db.execute(delete(ImageFindingEvent).where(ImageFindingEvent.finding_id.in_(ids)))
    count = db.execute(delete(ImageFinding).where(ImageFinding.image_digest == digest)).rowcount
    db.execute(delete(ScanRun).where(ScanRun.run_type == "image_scan", ScanRun.details["digest"].astext == digest))
    # Only clear resolution results. Keep Dockerfile declarations and running container inventory.
    db.execute(update(RepoImageRef).where(RepoImageRef.platform_digest == digest).values(
        platform_digest=None, digest_resolved_at=None, resolve_error=None))
    db.execute(update(RepoImageRef).where(RepoImageRef.digest == digest).values(
        digest=None, digest_resolved_at=None, resolve_error=None))
    db.execute(update(ImageInstance).where(ImageInstance.platform_digest == digest).values(
        platform_digest=None, origin="pending", origin_checked_at=None, import_approved_by=None, confirmed_at=None))
    db.execute(update(ImageInstance).where(ImageInstance.held_digest == digest).values(held_digest=None))
    db.delete(image)
    return {"findings_removed": count}
