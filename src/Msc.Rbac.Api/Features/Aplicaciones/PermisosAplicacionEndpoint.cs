using FastEndpoints;
using Msc.Rbac.Infrastructure.Aplicaciones;

namespace Msc.Rbac.Api.Features.Aplicaciones;

/// <summary>
/// GET /api/aplicaciones/permisos/{usuario}?sistema=10: la consulta de las 37 aplicaciones satélite (T-22).
/// No usa la sesión del portal: la aplicación se identifica con X-Aplicacion y X-Clave-Aplicacion.
/// </summary>
public sealed class PermisosAplicacionEndpoint(AutenticadorAplicaciones autenticador, ServicioPermisosAplicaciones permisos)
    : EndpointWithoutRequest<DocumentoPermisos>
{
    public override void Configure()
    {
        Get("/api/aplicaciones/permisos/{usuario}");
        AllowAnonymous();
    }

    public override async Task HandleAsync(CancellationToken ct)
    {
        // 1. La aplicación tiene que identificarse con su código y su clave (401 si no)
        var cabeceras = HttpContext.Request.Headers;
        if (!int.TryParse(cabeceras["X-Aplicacion"].ToString(), out var dcAplicacion)
            || !await autenticador.EsValidaAsync(dcAplicacion, cabeceras["X-Clave-Aplicacion"].ToString(), ct))
        {
            await Send.UnauthorizedAsync(ct);
            return;
        }

        // 2. El documento, desde Redis o desde SQL Server
        var usuario = (Route<string>("usuario") ?? "").Trim().ToLowerInvariant();
        var (documento, desdeCache) = await permisos.ObtenerAsync(usuario, ct);

        // 3. ?sistema= es opcional: deja solo los permisos de esa aplicación
        var sistema = Query<int?>("sistema", isRequired: false);
        if (sistema is not null)
            documento = documento with { Permisos = documento.Permisos.Where(p => p.DcSistema == sistema).ToList() };

        HttpContext.Response.Headers["X-Cache"] = desdeCache ? "HIT" : "MISS";
        await Send.OkAsync(documento, ct);
    }
}