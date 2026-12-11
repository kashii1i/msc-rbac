using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Logging;
using Msc.Rbac.Infrastructure.Datos;
using Msc.Rbac.Infrastructure.Sesiones;
using StackExchange.Redis;
namespace Msc.Rbac.Infrastructure.Aplicaciones;

/// <summary>
/// Procesa rbac.cambio_pendiente: a cada persona con cambios le sube la versión y le borra la copia de permisos
/// en Redis, así la próxima consulta de las aplicaciones lee lo nuevo desde SQL Server (CP-41).
/// </summary>
public sealed class ColaCambiosPermisos(
    FabricaConexiones conexiones, IConnectionMultiplexer redis, OpcionesPermisos opciones,
    ILogger<ColaCambiosPermisos> log)
{
    public async Task ProcesarAsync(CancellationToken ct)
    {
        // 1. Tomar los pendientes (si las dos instancias lo hacen a la vez, cada fila la toma solo una)
        const string tomar = """
            UPDATE TOP (500) rbac.cambio_pendiente
            SET procesado_en = SYSUTCDATETIME(), intentos = intentos + 1
            OUTPUT inserted.id_cambio, inserted.dc_usuario
            WHERE procesado_en IS NULL;
            """;

        var ids = new List<long>();
        var usuarios = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        await using (var cn = conexiones.Crear())
        {
            await cn.OpenAsync(ct);
            await using var cmd = new SqlCommand(tomar, cn);
            await using var lector = await cmd.ExecuteReaderAsync(ct);
            while (await lector.ReadAsync(ct))
            {
                ids.Add(lector.GetInt64(0));
                usuarios.Add(lector.GetString(1));
            }
        }
        if (usuarios.Count == 0 || !opciones.UsarCache)
            return;

        // 2. Subir la versión y después borrar la copia (en ese orden: así ninguna lectura vieja queda guardada)
        try
        {
            var db = redis.GetDatabase();
            var tareas = new List<Task>();
            foreach (var u in usuarios)
            {
                tareas.Add(db.StringIncrementAsync(ClavesRedis.PermisosVersion(u)));
                tareas.Add(db.KeyDeleteAsync(ClavesRedis.Permisos(u)));
            }
            await Task.WhenAll(tareas).WaitAsync(TimeSpan.FromSeconds(2), ct);
        }
        catch (Exception ex)
        {
            // 3. Si Redis falló, se devuelven a la cola para reintentar en la próxima vuelta
            log.LogWarning(ex, "No se pudo actualizar Redis para {Cantidad} usuarios; se reintentará.", usuarios.Count);
            await using var cn = conexiones.Crear();
            await cn.OpenAsync(CancellationToken.None);
            await using var cmd = new SqlCommand("""
                UPDATE rbac.cambio_pendiente SET procesado_en = NULL
                WHERE id_cambio IN (SELECT CAST(value AS bigint) FROM OPENJSON(@ids))
                """, cn);
            cmd.Parameters.AddWithValue("@ids", System.Text.Json.JsonSerializer.Serialize(ids));
            await cmd.ExecuteNonQueryAsync(CancellationToken.None);
        }
    }
        /// <summary>Para llamar al final de cada cambio: nunca hace fallar la operación (el trabajador reintenta).</summary>
    public async Task ProcesarSinFallarAsync(CancellationToken ct)
    {
        try { await ProcesarAsync(ct); }
        catch (Exception ex) { log.LogWarning(ex, "No se pudo procesar la cola al instante; se reintentará en 5 s."); }
    }
}