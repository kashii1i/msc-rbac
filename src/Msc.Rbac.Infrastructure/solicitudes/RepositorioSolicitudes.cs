using Microsoft.Data.SqlClient;
using Msc.Rbac.Infrastructure.Datos;
namespace Msc.Rbac.Infrastructure.Solicitudes;

/// <summary>Cómo terminó un intento de pedir acceso.</summary>
public enum ResultadoSolicitud
{
    Creada,
    NoEstaEnDirectorio,   // ERR-01
    YaTieneCuenta,        // ERR-02
    YaTienePendiente      // ERR-02
}

/// <summary>Una solicitud tal como la ve el Admin TI en la lista.</summary>
public sealed record SolicitudPendiente(
    int Id,
    string Usuario,
    string Nombre,
    string? Departamento,
    DateTime CreadaEn,
    string Estado);

/// <summary>Cómo terminó un intento de aprobar o rechazar.</summary>
public enum ResultadoResolucion
{
    Correcta,
    YaNoEstaPendiente,   // ERR-05
    MismaPersona         // ERR-04
}

/// <summary>Crea, lista y resuelve solicitudes de acceso en rbac.solicitud_acceso.</summary>
public sealed class RepositorioSolicitudes(FabricaConexiones conexiones)
{
    // Crea una solicitud de acceso para el usuario dado.
    public async Task<ResultadoSolicitud> CrearAsync(string usuario, CancellationToken ct)
    {
        const string sqlBuscar = """
            SELECT c.id_colaborador,
                   CASE WHEN EXISTS (SELECT 1 FROM rbac.cuenta cu WHERE cu.id_colaborador = c.id_colaborador)
                        THEN 1 ELSE 0 END
            FROM rbac.colaborador c
            JOIN dbo.tb_usuario_ad_staging ad ON ad.dc_usuario = c.dc_usuario
            WHERE c.dc_usuario = @usuario AND c.estado = 'ACTIVO'
            """;

        await using var cn = conexiones.Crear();
        await cn.OpenAsync(ct);

        int idColaborador;
        await using (var buscar = new SqlCommand(sqlBuscar, cn))
        {
            buscar.Parameters.AddWithValue("@usuario", usuario);
            await using var lector = await buscar.ExecuteReaderAsync(ct);
            if (!await lector.ReadAsync(ct))
                return ResultadoSolicitud.NoEstaEnDirectorio;
            if (lector.GetInt32(1) == 1)
                return ResultadoSolicitud.YaTieneCuenta;
            idColaborador = lector.GetInt32(0);
        }

        try
        {
            await using var insertar = new SqlCommand(
                "INSERT rbac.solicitud_acceso (id_colaborador) VALUES (@id)", cn);
            insertar.Parameters.AddWithValue("@id", idColaborador);
            await insertar.ExecuteNonQueryAsync(ct);
            return ResultadoSolicitud.Creada;
        }
        catch (SqlException ex) when (ex.Number is 2601 or 2627) // duplicado: ya hay una pendiente
        {
            return ResultadoSolicitud.YaTienePendiente;
        }
    }

    // Devuelve todas las solicitudes pendientes, las más antiguas primero.
    public async Task<List<SolicitudPendiente>> ListarPendientesAsync(CancellationToken ct)
    {
        const string sql = """
            SELECT s.id_solicitud, c.dc_usuario, c.nombre, c.departamento_ad, s.creada_en, s.estado
            FROM rbac.solicitud_acceso s
            JOIN rbac.colaborador c ON c.id_colaborador = s.id_colaborador
            WHERE s.estado = 'PENDIENTE'
            ORDER BY s.creada_en
            """;

        await using var cn = conexiones.Crear();
        await cn.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, cn);
        await using var lector = await cmd.ExecuteReaderAsync(ct);

        var lista = new List<SolicitudPendiente>();
        while (await lector.ReadAsync(ct))
        {
            lista.Add(new SolicitudPendiente(
                lector.GetInt32(0),
                lector.GetString(1),
                lector.GetString(2),
                lector.IsDBNull(3) ? null : lector.GetString(3),
                lector.GetDateTime(4),
                lector.GetString(5)));
        }
        return lista;
    }

    // Rechaza una solicitud si todavía está pendiente.
    public async Task<ResultadoResolucion> RechazarAsync(int idSolicitud, int idAdmin, CancellationToken ct)
    {
        const string sql = """
            UPDATE rbac.solicitud_acceso
            SET estado = 'RECHAZADA', resuelta_en = SYSUTCDATETIME(), resuelta_por = @admin
            WHERE id_solicitud = @id AND estado = 'PENDIENTE'
            """;

        await using var cn = conexiones.Crear();
        await cn.OpenAsync(ct);
        await using var cmd = new SqlCommand(sql, cn);
        cmd.Parameters.AddWithValue("@id", idSolicitud);
        cmd.Parameters.AddWithValue("@admin", idAdmin);

        try
        {
            var filas = await cmd.ExecuteNonQueryAsync(ct);
            return filas == 0 ? ResultadoResolucion.YaNoEstaPendiente : ResultadoResolucion.Correcta;
        }
        catch (SqlException ex) when (ex.Number == 547) // viola ck_solicitud_separacion (RI-03)
        {
            return ResultadoResolucion.MismaPersona;
        }
    }
}