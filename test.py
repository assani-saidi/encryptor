from email.mime import message

from cryptography.hazmat.primitives.asymmetric import rsa
import cryptography.hazmat.primitives.serialization as serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes


class User:
    def __init__(self, name):
        self.name = name
        self.friends = []

    def generate_keys(self):
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )
        public_key = private_key.public_key()
        return private_key, public_key

    def handshake(self, user, relationship_token=None):
        if relationship_token is None:
            private_key, public_key = self.generate_keys()
            relationship_token = public_key.public_bytes(encoding=serialization.Encoding.PEM,
                                                         format=serialization.PublicFormat.SubjectPublicKeyInfo).decode('utf-8')
            user_token = user.handshake(self, relationship_token)
            if user_token:
                friend = Friend(user, private_key, public_key, user_token)
                self.friends.append(friend)
                return True
            else:
                return False
        else:
            accept = input(
                f"{user.name} has sent you a relationship token. Do you accept the friendship? (yes/no): ")
            if accept.strip().lower() == "yes":
                private_key, public_key = self.generate_keys()
                friend = Friend(user, private_key, public_key,
                                relationship_token)
                self.friends.append(friend)
                user_relationship_token = public_key.public_bytes(encoding=serialization.Encoding.PEM,
                                                                  format=serialization.PublicFormat.SubjectPublicKeyInfo).decode('utf-8')
                return user_relationship_token
            else:
                return None

    def find_friend(self, friend_name) -> Friend:
        for friend in self.friends:
            if friend.user.name == friend_name:
                return friend
        raise ValueError(
            f"{friend_name} is not in {self.name}'s friends list.")

    def send_message(self, friend: Friend, message):
        encrypted_message = friend.encrypt_data(message)
        return encrypted_message

    def receive_message(self, friend: Friend, message):
        decrypted_message = friend.decrypt_data(message)
        return decrypted_message


class Friend:
    def __init__(self, user: User, private_key: rsa.RSAPrivateKey, public_key: rsa.RSAPublicKey, relationship_token: str):
        self.user = user
        self.relationship_token = relationship_token
        self.private_key = private_key
        self.public_key = public_key

    def encrypt_data(self, data):
        friend_public_key = serialization.load_pem_public_key(
            self.relationship_token.encode("utf-8")
        )

        encrypted_message = friend_public_key.encrypt(
            data.encode("utf-8"),
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        return encrypted_message

    def decrypt_data(self, data):
        decrypted_message = self.private_key.decrypt(
            data,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        return decrypted_message.decode("utf-8")


if __name__ == "__main__":
    user1 = User("Alice")
    user2 = User("Bob")

    # Alice initiates a handshake with Bob
    user1.handshake(user2)

    for user in [user1, user2]:
        for friend in user.friends:
            print(
                f"""{user.name.upper()} Friends List:\nName: {friend.user.name}\nRelationship Token: {friend.relationship_token[14:20]}...\n""")

    sent_msg = user2.send_message(user2.find_friend(
        user1.name), f"Hello {user1.name}! This is {user2.name}.")
    received_msg = user1.receive_message(user1.find_friend(user2.name), sent_msg)

    print(
        f"{user2.name} send an encrypted message to {user1.name}: {sent_msg[0:10]}...")
    print(f"{user1.name} received a message from {user2.name}: {received_msg}")
