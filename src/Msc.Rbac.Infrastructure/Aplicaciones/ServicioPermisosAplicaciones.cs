using System.Text.Json;
using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Logging;
using Msc.Rbac.Infrastructure.Datos;
using Msc.Rbac.Infrastructure.Sesiones;
using StackExchange.Redis;
namespace Msc.Rbac.Infrastructure.Aplicaciones;

/// <summary>Un permiso tal como lo reciben las aplicaciones satélite.</summary>
public sealed record PermisoAplicacion(int DcSistema, string Sistema, int DcPerfil, string Perfil, string Origen);

/// <summary>Lo que recibe una aplicación al preguntar por un usuario (T-22).</summary>
public sealed record DocumentoPermisos(string Usuario, long Version, List<PermisoAplicacion> Permisos);

/// <summary>Si se usa Redis o no (con Permisos__UsarCache=false, escenario RD-02 de la prueba de carga).</summary>
public sealed record OpcionesPermisos(bool UsarCache);

/// <summary>
/// Arma el documento de permisos de un usuario: primero en Redis (10 minutos) y si no está, desde SQL Server.
/// Si Redis no responde en 50 ms, responde desde SQL y deja una alerta (RD-03).
/// </summary>
public sealed class ServicioPermisosAplicaciones(
    FabricaConexiones conexiones, IConnectionMultiplexer redis, OpcionesPermisos opciones,
    ILogger<ServicioPermisosAplicaciones> log)
{
    private static readonly TimeSpan Duracion = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan Espera = TimeSpan.FromMilliseconds(50);
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private long ultimaAlerta;

    /// <summary>Devuelve el documento y si vino de la caché (HIT) o de SQL Server (MISS).</summary>
    public async Task<(DocumentoPermisos Documento, bool DesdeCache)> ObtenerAsync(string usuario, CancellationToken ct)
    {
        var clave = ClavesRedis.Permisos(usuario);
        var claveVersion = ClavesRedis.PermisosVersion(usuario);
        var db = redis.GetDatabase();
        RedisValue version = RedisValue.Null;
        var redisResponde = opciones.UsarCache;

        // 1. ¿Está en Redis?
        if (redisResponde)
        {
            try
            {
                var lectura = db.StringGetAsync([clave, claveVersion]);
                if (await Task.WhenAny(lectura, Task.Delay(Espera, ct)) == lectura)
                {
                    var valores = await lectura;
                    if (valores[0].HasValue)
                        return (JsonSerializer.Deserialize<DocumentoPermisos>(valores[0].ToString(), Json)!, true);
                    version = valores[1];
                }
                else
                {
                    redisResponde = false;
                    Alertar(null);
                }
            }
            catch (Exception ex)
            {
                redisResponde = false;
                Alertar(ex);
            }
        }

        // 2. No estaba (o Redis no responde): se lee de SQL Server, la fuente de verdad
        var documento = new DocumentoPermisos(usuario, version.TryParse(out long v) ? v : 0, await LeerDeSqlAsync(usuario, ct));

        // 3. Se guarda en Redis, pero solo si nadie cambió sus permisos mientras se leía SQL (CP-41)
        if (redisResponde)
        {
            try
            {
                var tran = db.CreateTransaction();
                tran.AddCondition(version.IsNull ? Condition.KeyNotExists(claveVersion) : Condition.StringEqual(claveVersion, version));
                _ = tran.StringSetAsync(clave, JsonSerializer.Serialize(documento, Json), Duracion);
                await tran.ExecuteAsync();
            }
            catch (Exception ex)
            {
                Alertar(ex);
            }
        }
        return (documento, false);
    }

    private async Task<List<PermisoAplicacion>> LeerDeSqlAsync(string usuario, CancellationToken ct)
    {
        const string sql = """
            SELECT pe.dc_sistema, s.dg_sistema, pe.dc_perfil, lp.dg_perfil, pe.origen
            FROM rbac.permiso_efectivo pe
            JOIN rbac.colaborador c ON c.dc_usuario = pe.dc_usuario AND c.estado = 'ACTIVO'
            JOIN dbo.tb_sistema s ON s.dc_sistema = pe.dc_sistema
            JOIN dbo.tb_perfil lp ON lp.dc_perfil = pe.dc_perfil
            WHERE pe.dc_usuario = @usuario
            ORDER BY pe.dc_sistema, pe.dc_perfil
            """;

        await using var cn = conexiones.Crear();
        await cn.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, cn);
        cmd.Parameters.AddWithValue("@usuario", usuario);
        await using var lector = await cmd.ExecuteReaderAsync(ct);

        var lista = new List<PermisoAplicacion>();
        while (await lector.ReadAsync(ct))
            lista.Add(new PermisoAplicacion(lector.GetInt32(0), lector.GetString(1), lector.GetInt32(2),
                lector.GetString(3), lector.GetString(4)));
        return lista;
    }

    // Alerta RD-03, como mucho una vez cada 30 segundos para no llenar el registro con 600 consultas por segundo.
    private void Alertar(Exception? ex)
    {
        var ahora = Environment.TickCount64;
        var anterior = Interlocked.Read(ref ultimaAlerta);
        if (ahora - anterior < 30_000 || Interlocked.CompareExchange(ref ultimaAlerta, ahora, anterior) != anterior)
            return;
        log.LogWarning(ex, "ALERTA RD-03: Redis no responde en 50 ms; los permisos se están leyendo desde SQL Server.");
    }
}