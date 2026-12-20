//! Where a resource's builds run (decision n86): its target platforms and
//! the server each group of them would build on now.

use axum::Json;
use axum::extract::State;
use kubeify_core::authz::Permission;
use kubeify_core::deploy::spec::ResourceSpec;
use kubeify_core::{Error as CoreError, ResourceId};
use uuid::Uuid;

use super::resources::load_authorized;
use crate::actor::Caller;
use crate::deploy::multiarch::{self, BuildPlanView};
use crate::error::{ApiError, ApiPath, Problem};
use crate::state::AppState;

/// The platforms a deploy of the resource would build and where each group
/// of them would build now (`resource:read`): natively on a server of that
/// platform, or by QEMU emulation; `busy` when that server runs as many
/// builds as it may (the build would wait), `error_code` when none could
/// (`no_builder_for_platform`, `no_build_server`, ...). Nothing is
/// reserved; a deploy places its builds again.
#[utoipa::path(
    get, path = "/api/v1/resources/{resource_id}/build-plan", tag = "builds", operation_id = "getBuildPlan",
    params(("resource_id" = Uuid, Path, description = "Resource ID")),
    responses(
        (status = 200, description = "Build plan.", body = BuildPlanView),
        (status = 403, description = "Missing resource:read.", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "Unknown resource.", body = Problem, content_type = "application/problem+json"),
    ),
)]
pub async fn get_build_plan(
    State(state): State<AppState>,
    caller: Caller,
    ApiPath(resource_id): ApiPath<Uuid>,
) -> Result<Json<BuildPlanView>, ApiError> {
    let r = load_authorized(
        &state,
        &caller,
        ResourceId::from_uuid(resource_id),
        Permission::ResourceRead,
    )
    .await?;
    let spec: ResourceSpec = serde_json::from_value(r.spec.clone())
        .map_err(|e| ApiError::from(CoreError::internal(e)))?;
    Ok(Json(
        multiarch::preview(&state, &r, &spec, r.server_id).await?,
    ))
}
