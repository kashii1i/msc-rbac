using Msc.Rbac.Infrastructure.Aplicaciones;

namespace Msc.Rbac.Api.Features.Aplicaciones;

/// <summary>Cada 5 segundos procesa la cola, por si algún cambio no alcanzó a borrar la caché al instante.</summary>
public sealed class TrabajadorCambiosPermisos(ColaCambiosPermisos cola, ILogger<TrabajadorCambiosPermisos> log)
    : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try { await cola.ProcesarAsync(ct); }
            catch (Exception ex) when (!ct.IsCancellationRequested) { log.LogWarning(ex, "Falló la cola de cambios de permisos."); }
            await Task.Delay(TimeSpan.FromSeconds(5), ct);
        }
    }
}