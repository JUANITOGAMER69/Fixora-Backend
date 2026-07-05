import bcrypt from "bcrypt";
import jwt from "jsonwebtoken";

import usuarioRepository from "../repositories/usuario.repository.js";

import { MENSAJES } from "../constants/mensajes.js";

class UsuarioService {

    async registrar(datos) {

        const usuarioExistente =
            await usuarioRepository.buscarPorCorreo(
                datos.correo
            );

        if (usuarioExistente) {

            throw new Error(
                MENSAJES.USUARIO_EXISTE
            );

        }

        const hash =
            await bcrypt.hash(
                datos.contrasena,
                10
            );

        datos.contrasena = hash;

        return await usuarioRepository.crear(datos);

    }

    async login(correo, contrasena) {

        const usuario =
            await usuarioRepository.buscarPorCorreo(
                correo
            );

        if (!usuario) {

            throw new Error(
                MENSAJES.CREDENCIALES_INVALIDAS
            );

        }

        const coincide =
            await bcrypt.compare(
                contrasena,
                usuario.contrasena
            );

        if (!coincide) {

            throw new Error(
                MENSAJES.CREDENCIALES_INVALIDAS
            );

        }

        usuario.ultimo_acceso = new Date();

        await usuario.save();

        const token = jwt.sign(

            {

                id: usuario._id,

                rol: usuario.rol

            },

            process.env.JWT_SECRET,

            {

                expiresIn: "7d"

            }

        );

        return {

            usuario,

            token

        };

    }

    async obtenerPorId(id) {

        return await usuarioRepository.buscarPorId(id);

    }

    async actualizar(id, datos) {

        return await usuarioRepository.actualizar(

            id,

            datos

        );

    }

    async eliminar(id) {

        return await usuarioRepository.eliminar(id);

    }
        async obtenerTodos() {

    return await usuarioRepository.obtenerTodos();

}
}

export default new UsuarioService();