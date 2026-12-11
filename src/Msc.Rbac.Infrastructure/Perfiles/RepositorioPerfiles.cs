using Microsoft.Data.SqlClient;
using Msc.Rbac.Infrastructure.Datos;
namespace Msc.Rbac.Infrastructure.Perfiles;

/// <summary>Un perfil tal como lo ve el Admin TI.</summary>
public sealed record PerfilResumen(int Id, string Nombre, string Departamento, int Version, bool Activo);

/// <summary>Un permiso que se puede poner en un perfil: un perfil legado de un sistema.</summary>
public sealed record PermisoCatalogo(int IdSistema, string Sistema, int IdPerfilLegado, string PerfilLegado);

/// <summary>Alguien que tiene el perfil asignado, y en qué versión.</summary>
public sealed record Asignado(string Usuario, string Nombre, int Version);

/// <summary>Un perfil completo: sus permisos actuales, quién lo tiene y su marca para la concurrencia.</summary>
public sealed record PerfilDetalle(
    int Id, string Nombre, string Departamento, int Version, bool Activo,
    List<PermisoCatalogo> Permisos, List<Asignado> Asignados, string Marca);

/// <summary>Lee los perfiles corporativos de rbac.perfil.</summary>
public sealed class RepositorioPerfiles(FabricaConexiones conexiones)
{
    public async Task<List<PerfilResumen>> ListarAsync(CancellationToken ct)
    {
        const string sql = """
            SELECT p.id_perfil, p.nombre, d.nombre, p.version_actual, p.activo
            FROM rbac.perfil p
            JOIN rbac.departamento d ON d.id_departamento = p.id_departamento
            ORDER BY d.nombre, p.nombre
            """;

        await using var cn = conexiones.Crear();
        await cn.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, cn);
        await using var lector = await cmd.ExecuteReaderAsync(ct);

        var lista = new List<PerfilResumen>();
        while (await lector.ReadAsync(ct))
        {
            lista.Add(new PerfilResumen(
                lector.GetInt32(0),
                lector.GetString(1),
                lector.GetString(2),
                lector.GetInt32(3),
                lector.GetBoolean(4)));
        }
        return lista;
    }
    
    public async Task<List<PermisoCatalogo>> CatalogoAsync(CancellationToken ct)
    {
        const string sql = """
            SELECT s.dc_sistema, s.dg_sistema, p.dc_perfil, p.dg_perfil
            FROM dbo.tb_perfil p
            JOIN dbo.tb_sistema s ON s.dc_sistema = p.dc_sistema
            WHERE p.dm_vigente = 'S'
            ORDER BY s.dg_sistema, p.dg_perfil
            """;

            await using var cn = conexiones.Crear();
            await cn.OpenAsync(ct);
            await using var cmd = new SqlCommand(sql, cn);
            await using var lector = await cmd.ExecuteReaderAsync(ct);

            var lista = new List<PermisoCatalogo>();
            while (await lector.ReadAsync(ct))
                lista.Add(new PermisoCatalogo(lector.GetInt32(0), lector.GetString(1), lector.GetInt32(2), lector.GetString(3)));
            return lista;  
    }

    // Devuelve el perfil con sus permisos de la versión actual y quiénes lo tienen asignado. null si no existe.
    public async Task<PerfilDetalle?> DetalleAsync(int idPerfil, CancellationToken ct)
    {
        const string sql = """
            SELECT p.id_perfil, p.nombre, d.nombre, p.version_actual, p.activo, p.fila_version
            FROM rbac.perfil p
            JOIN rbac.departamento d ON d.id_departamento = p.id_departamento
            WHERE p.id_perfil = @id;

            SELECT s.dc_sistema, s.dg_sistema, lp.dc_perfil, lp.dg_perfil
            FROM rbac.perfil p
            JOIN rbac.perfil_version_permiso pvp ON pvp.id_perfil = p.id_perfil AND pvp.version = p.version_actual
            JOIN dbo.tb_sistema s ON s.dc_sistema = pvp.dc_sistema
            JOIN dbo.tb_perfil lp ON lp.dc_perfil = pvp.dc_perfil
            WHERE p.id_perfil = @id
            ORDER BY s.dg_sistema, lp.dg_perfil;

            SELECT c.dc_usuario, c.nombre, a.version
            FROM rbac.asignacion_perfil a
            JOIN rbac.colaborador c ON c.id_colaborador = a.id_colaborador
            WHERE a.id_perfil = @id AND a.fecha_fin IS NULL AND c.estado = 'ACTIVO'
            ORDER BY c.nombre;
            """;

        await using var cn = conexiones.Crear();
        await cn.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, cn);
        cmd.Parameters.AddWithValue("@id", idPerfil);
        await using var lector =await cmd.ExecuteReaderAsync(ct);

        // 1. El perfil
        if (!await lector.ReadAsync(ct))
            return null;
        var id = lector.GetInt32(0);
        var nombre = lector.GetString(1);
        var departamento = lector.GetString(2);
        var version = lector.GetInt32(3);
        var activo = lector.GetBoolean(4);
        var marca = Convert.ToBase64String((byte[])lector[5]);

        // 2. Sus permisos
        await lector.NextResultAsync(ct);
        var permisos = new List<PermisoCatalogo>();
        while (await lector.ReadAsync(ct))
            permisos.Add(new PermisoCatalogo(lector.GetInt32(0), lector.GetString(1), lector.GetInt32(2), lector.GetString(3)));

        // 3. Quiénes lo tienen
        await lector.NextResultAsync(ct);
        var asignados = new List<Asignado>();
        while (await lector.ReadAsync(ct))
            asignados.Add(new Asignado(lector.GetString(0), lector.GetString(1), lector.GetInt32(2)));

        return new PerfilDetalle(id, nombre, departamento, version, activo, permisos, asignados, marca);
    }
}